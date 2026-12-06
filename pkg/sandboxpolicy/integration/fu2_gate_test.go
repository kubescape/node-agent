package integration

// Regression tests for the fu2 follow-ups on the gate and the plugin: the
// inherited Strict mark sentinel (CodeRabbit #1176 4810415619), the
// sectionless Selected unmark (owner batch 18), the hold's commit check
// (CodeRabbit #1176 4810415638), the cgroup-ID watermark and the re-proof
// of a cgroup (rev-a MEDIUMs on #1176), end to end through the real node
// owner where it can run unprivileged, and the S5b review v2 C1 and C2
// probes.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	privruntime "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_privilege/runtime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	kubefake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

var fu2Req = sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}}

// TestFU2InheritedStrictMarkIsRetried (CodeRabbit #1176 4810415619): an
// Audit mark refused by a previous run's Strict pending mark
// (ErrInheritedStrictMark, an ErrPolicyEntry) is not a definitive outcome:
// the payload keeps no memo and the refresh's reclassification retries the
// mark at the same sequence. An adopted policy-slot entry (a plain
// ErrPolicyEntry) still is.
func TestFU2InheritedStrictMarkIsRetried(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		retry bool
	}{
		{name: "inherited Strict mark", err: fmt.Errorf("privilege pod ns/pod: %w", sandboxpolicy.ErrInheritedStrictMark), retry: true},
		{name: "policy-slot entry", err: fmt.Errorf("privilege pod ns/pod: %w", sandboxpolicy.ErrPolicyEntry)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, backend := nriTestService(t)
			useAuditPolicy(t, s, backend.fakeGateBackend)
			n := readyNRIGate(t, s, backend)
			c := n.Classify(t.Context(), fu2Req)
			sb, err := n.Sandbox(nriTestPod("sb1", 42))
			if err != nil {
				t.Fatal(err)
			}
			backend.mu.Lock()
			backend.markErr = tc.err
			backend.mu.Unlock()
			if _, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil {
				t.Fatal(err)
			}
			wantMemo := c.Seq
			if tc.retry {
				wantMemo = sandboxpolicy.Seq{}
			}
			if p := v4Payload(n); p.seq != wantMemo {
				t.Fatalf("memo %+v, want %+v", p.seq, wantMemo)
			}
			n.reclassifyUnbound(t.Context(), nil, c.Seq)
			want := 1
			if tc.retry {
				want = 2
			}
			if got := backend.count("MarkPod"); got != want {
				t.Fatalf("MarkPod calls %d, want %d: %v", got, want, backend.calls)
			}
		})
	}
}

// fu2SourcesPolicy is an enforce policy with ContainerProfile sources: the
// pod is Selected and Strict, with no section a pod mark holds (sources).
func fu2SourcesPolicy() *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{"apiVersion": api.SchemeGroupVersion.String(), "kind": "SandboxPolicy", "metadata": map[string]any{"name": "sourced", "namespace": "ns", "uid": "sourced-uid", "generation": int64(1)},
		"spec": map[string]any{"selector": map[string]any{"podSelector": map[string]any{}}, "mode": "enforce", "containers": []any{"*"},
			"sources":   []any{map[string]any{"containerProfile": map[string]any{"name": "profile"}, "include": []any{"execs"}}},
			"privilege": map[string]any{"default": "allow", "rules": []any{map[string]any{"name": "no-chroot", "action": "deny", "target": map[string]any{"syscall": []any{"chroot"}}}}}}}}
}

// fu2Mode returns p with its mode set.
func fu2Mode(p *unstructured.Unstructured, mode string) *unstructured.Unstructured {
	_ = unstructured.SetNestedField(p.Object, mode, "spec", "mode")
	return p
}

// fu2ExecOnlyPolicy is an exec-only policy: Selected, no section a pod mark
// holds, no shape; Strict in enforce mode.
func fu2ExecOnlyPolicy(mode string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{"apiVersion": api.SchemeGroupVersion.String(), "kind": "SandboxPolicy", "metadata": map[string]any{"name": "exec", "namespace": "ns", "uid": "exec-uid", "generation": int64(1)},
		"spec": map[string]any{"selector": map[string]any{"podSelector": map[string]any{}}, "mode": mode, "containers": []any{"*"}, "exec": map[string]any{"default": "deny"}}}}
}

// TestFU2AuditSourcesSharesUnmarkBackoff (owner batch 18; Copilot #1178
// 4802098741): a pod whose policy turns into an Audit one with sources
// (Selected, not Strict, no section, a shape) loses its older mark through
// the reclassification and unmarkDeselected alike, and both share one
// backoff for that outcome: with a failing unmark, two refreshes try it,
// then nothing until the retry is due. (The Strict exec-only case is
// TestCopilot10ExecOnlyReplacementSharesUnmarkBackoff.)
func TestFU2AuditSourcesSharesUnmarkBackoff(t *testing.T) {
	s, inner := nriTestService(t)
	backend := &c3UnmarkFailBackend{nriTestBackend: inner}
	s.backend = backend
	s.inputEpoch.Store(1)
	n := readyNRIGate(t, s, inner)
	s.nriGate = n
	clock := v4Clock(n)
	refresh := func() {
		s.bindPods(t.Context())
		s.gate.Load().wait()
	}
	refresh()
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.JoinAndMark(t.Context(), sb, n.Classify(t.Context(), fu2Req), soon()); err != nil {
		t.Fatal(err)
	}
	c3UsePolicies(t, s, inner.fakeGateBackend, fu2Mode(fu2SourcesPolicy(), "audit"))
	s.inputEpoch.Add(1)
	if c := n.Classify(t.Context(), fu2Req); c.Class != sandboxpolicy.PodSelected || c.Strict || len(c.Sections) != 0 || c.Shape&sandboxpolicy.ShapeSources == 0 {
		t.Fatalf("setup: Audit sources classification %+v", c)
	}
	backend.fail.Store(true)
	refresh()
	refresh()
	if p := v4Payload(n); p.fails != 2 || !p.retryAt.After(*clock) {
		t.Fatalf("no shared backoff after 2 failed unmarks: payload %+v", p)
	}
	before := backend.unmarks.Load()
	for range 5 {
		refresh()
	}
	if got := backend.unmarks.Load() - before; got != 0 {
		t.Fatalf("5 refreshes mid-backoff at one sequence: %d UnmarkPod, want 0", got)
	}
	backend.fail.Store(false)
	*clock = clock.Add(time.Minute)
	refresh()
	if n.HoldsMark("pod-uid") || inner.rec("pod-uid") != nil {
		t.Fatalf("after the backoff, the unmark did not go through: %v", inner.callNames())
	}
}

// TestFU2UnmarkPathsAgree (owner batch 18 read fail-closed, rev-b HIGH-1
// and LOW-3): the refresh's unmarkDeselected (a pod only the API path
// bound) and the reclassification (an NRI-marked pod the API path does not
// send) decide a Selected pod with no section a pod mark holds alike, for
// the four combinations of Strict and shape: the mark goes unless the pod
// is Strict with a shape.
func TestFU2UnmarkPathsAgree(t *testing.T) {
	for _, tc := range []struct {
		name   string
		policy func() *unstructured.Unstructured
		strict bool
		shape  bool
	}{
		{name: "audit, no shape", policy: func() *unstructured.Unstructured { return fu2ExecOnlyPolicy("audit") }},
		{name: "strict, no shape", policy: func() *unstructured.Unstructured { return fu2ExecOnlyPolicy("enforce") }, strict: true},
		{name: "audit, sources", policy: func() *unstructured.Unstructured { return fu2Mode(fu2SourcesPolicy(), "audit") }, shape: true},
		{name: "strict, sources", policy: fu2SourcesPolicy, strict: true, shape: true},
	} {
		want := !tc.strict || !tc.shape
		t.Run(tc.name+"/reclassify", func(t *testing.T) {
			s, backend := nriTestService(t)
			n := readyNRIGate(t, s, backend)
			s.nriGate = n
			sb, err := n.Sandbox(nriTestPod("sb1", 42))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := n.JoinAndMark(t.Context(), sb, n.Classify(t.Context(), fu2Req), soon()); err != nil {
				t.Fatal(err)
			}
			c3UsePolicies(t, s, backend.fakeGateBackend, tc.policy())
			s.inputEpoch.Add(1)
			c := n.Classify(t.Context(), fu2Req)
			if c.Class != sandboxpolicy.PodSelected || len(c.Sections) != 0 || c.Strict != tc.strict || (c.Shape != 0) != tc.shape {
				t.Fatalf("setup: classification %+v", c)
			}
			s.podSeq = &c.Seq
			for range 3 {
				s.bindPodPlans(t.Context(), nil, nil, nil, nil, false)
			}
			// Each outcome on its own (PR #1231 CodeRabbit 4813351899): the
			// unmark call, the backend record and the gate's mark.
			if called := backend.count("UnmarkPod") > 0; called != want {
				t.Fatalf("UnmarkPod called %v, want %v: calls %v", called, want, backend.calls)
			}
			if gone := backend.rec("pod-uid") == nil; gone != want {
				t.Fatalf("backend record removed %v, want %v: calls %v", gone, want, backend.calls)
			}
			if held := n.HoldsMark("pod-uid"); held == want {
				t.Fatalf("gate holds the mark %v, want %v", held, !want)
			}
		})
		t.Run(tc.name+"/refresh", func(t *testing.T) {
			b, s, client := deselectService(t)
			if _, err := client.Resource(sandboxpolicy.PolicyGVR).Namespace("ns").Create(t.Context(), tc.policy(), metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
			deletePolicy(t, client, "priv")
			resync(t, s)
			// Each pod on its own (PR #1231 CodeRabbit 4813351899).
			for _, uid := range []types.UID{"pod-uid", "pod2-uid"} {
				if gone := b.rec(uid) == nil; gone != want {
					t.Fatalf("%s: record removed %v, want %v: calls %v", uid, gone, want, b.callNames())
				}
			}
		})
	}
}

// fu2CommitBackend runs after (afterRead) or before (beforeRead) each
// hold read-back a commit of the pod, as a refresh's bind returning then.
type fu2CommitBackend struct {
	*fakeGateBackend
	gate                  *podGate
	afterRead, beforeRead atomic.Bool
}

func (b *fu2CommitBackend) commit() {
	b.gate.afterBind([]sandboxpolicy.PodBinding{{PodUID: "pod-uid"}}, b.gate.releases)
}

func (b *fu2CommitBackend) EnsurePodBound(ctx context.Context, uid types.UID, plan sandboxpolicy.Plan) []sandboxpolicy.PodSectionResult {
	res := b.fakeGateBackend.EnsurePodBound(ctx, uid, plan)
	if b.beforeRead.Load() {
		b.commit()
	}
	return res
}

func (b *fu2CommitBackend) ConfirmPod(uid types.UID, cgroupID uint64, plan sandboxpolicy.Plan) []sandboxpolicy.PodSectionConfirmation {
	res := b.fakeGateBackend.ConfirmPod(uid, cgroupID, plan)
	if b.afterRead.Load() {
		b.commit()
	}
	return res
}

// TestFU2HoldRefusesAfterACommit (CodeRabbit #1176 4810415638): a hold
// that ends at its deadline returns its last read-back only while no
// write of the pod's plan landed after that read; otherwise none, with
// errCommittedAfterRead, so the create is refused. A commit before the
// read is in it: the read-back is returned.
func TestFU2HoldRefusesAfterACommit(t *testing.T) {
	for _, tc := range []struct {
		name             string
		before, after    bool
		wantCommitRefuse bool
	}{
		{name: "no commit"},
		{name: "commit before the read", before: true},
		{name: "commit after the read", after: true, wantCommitRefuse: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &fu2CommitBackend{fakeGateBackend: newFakeGateBackend()}
			g := newPodGate(t.Context(), b, nil)
			b.gate = g
			c := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce))
			if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), c, soon()); err != nil {
				t.Fatal(err)
			}
			b.beforeRead.Store(tc.before)
			b.afterRead.Store(tc.after)
			// Another plan than the record's: never Confirmed, so the hold
			// runs to its deadline.
			other := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p9", api.ModeEnforce))
			confs, err := g.HoldUntilConfirmed(t.Context(), "pod-uid", "sb1", other, time.Now().Add(60*time.Millisecond))
			if !errors.Is(err, errWorkDeadline) {
				t.Fatalf("hold: %v, want errWorkDeadline", err)
			}
			if got := errors.Is(err, errCommittedAfterRead); got != tc.wantCommitRefuse || (len(confs) == 0) != tc.wantCommitRefuse {
				t.Fatalf("hold: %+v %v, want refused for a later commit: %v", confs, err, tc.wantCommitRefuse)
			}
			g.wait()
		})
	}
}

// TestFU2CommitsCount (CodeRabbit #1176 4810415638): a mark, an unmark and
// a refresh's bind of the pod each count a commit once they returned.
func TestFU2CommitsCount(t *testing.T) {
	b := newFakeGateBackend()
	g := newPodGate(t.Context(), b, nil)
	commits := func() uint64 {
		g.podMu.Lock()
		defer g.podMu.Unlock()
		return g.pods["pod-uid"].commits
	}
	c := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce))
	if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), c, soon()); err != nil {
		t.Fatal(err)
	}
	if got := commits(); got != 1 {
		t.Fatalf("after a mark: %d commits, want 1", got)
	}
	g.afterBind([]sandboxpolicy.PodBinding{{PodUID: "pod-uid"}, {PodUID: "other"}}, g.releases)
	if got := commits(); got != 2 {
		t.Fatalf("after a refresh's bind: %d commits, want 2", got)
	}
	if err := g.Unmark(t.Context(), testSandbox("sb1"), sandboxpolicy.Seq{Config: 2, Input: 2}, soon()); err != nil {
		t.Fatal(err)
	}
	if got := commits(); got != 3 {
		t.Fatalf("after an unmark: %d commits, want 3", got)
	}
	if _, err := g.HoldUntilConfirmed(t.Context(), "pod-uid", "sb1", c, time.Now().Add(30*time.Millisecond)); err == nil {
		t.Fatal("setup: the unmarked pod confirmed")
	}
	if got := commits(); got != 3 {
		t.Fatalf("a hold counted a commit: %d, want 3", got)
	}
	g.wait()
}

// fu2NoEngine is a privilege engine that never starts an instance: the
// end-to-end tests below need the node owner's restart and proof state
// only.
type fu2NoEngine struct{}

func (fu2NoEngine) Start(context.Context, string, privruntime.Config) (igbackend.PrivilegeInstance, error) {
	return nil, errors.New("no instance in this test")
}

// fu2RealBackend is a SectionBackend over the real privilege node owner,
// with restart survival off after a read failure when off (its pin root's
// section path is a file, so the previous runs' sets cannot be read).
func fu2RealBackend(t *testing.T, off bool) (*sandboxpolicy.SectionBackend, *igbackend.PrivilegeBackend) {
	t.Helper()
	priv, err := igbackend.NewPrivilege(fu2NoEngine{}, nil, "fu2")
	if err != nil {
		t.Fatal(err)
	}
	if off {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, sandboxpolicy.SectionPrivilege), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := priv.RestartSurvival(root); err == nil {
			t.Fatal("setup: restart survival read a file as its pin root")
		}
	}
	sb, err := sandboxpolicy.NewSectionBackend(newFakeGateBackend(), priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	return sb, priv
}

// TestFU2WatermarkThroughRealNodeOwner (batch 17 follow-up; rev-a's
// untested wiring): nriGate.AdoptedStrict → SectionBackend.AdoptedPending
// → the real node owner's AdoptedPending. With restart survival off after
// a read failure, or a section unavailable with its pinned sets kept, a
// pod cgroup is refused (an error), unless its ID is above the watermark
// taken from node-agent's own cgroup: no previous run can have marked it.
// Cgroup 0 and cgroups at or below the watermark stay refused; an unread
// watermark narrows nothing.
func TestFU2WatermarkThroughRealNodeOwner(t *testing.T) {
	for _, kept := range []bool{false, true} {
		t.Run(fmt.Sprintf("network section kept %v", kept), func(t *testing.T) {
			back, _ := fu2RealBackend(t, true)
			if kept {
				back.WithNetwork(nil, keptPins(sandboxpolicy.SectionNetwork, errors.New("network image not loaded"), true))
			}
			s, _ := nriTestService(t)
			s.backend = back
			n := s.newNRIGate(back, "/proc")
			ask := func(cgroup uint64) (bool, error) {
				return n.AdoptedStrict(startgate.Sandbox{UID: "pod-uid", CgroupID: cgroup}, soon())
			}
			for _, cgroup := range []uint64{0, 400, 500} {
				if strict, err := ask(cgroup); strict || !errors.Is(err, sandboxpolicy.ErrPinnedSetsKept) {
					t.Fatalf("no watermark, cgroup %d: %v %v, want ErrPinnedSetsKept", cgroup, strict, err)
				}
			}
			// An unread watermark: reported, nothing narrowed.
			var reported []error
			s.options.OnError = func(err error) { reported = append(reported, err) }
			s.setCgroupWatermark(func(uint32) ([]byte, error) { return nil, errors.New("EPERM") })
			if strict, err := ask(500); strict || err == nil || len(reported) != 1 {
				t.Fatalf("unread watermark: %v %v, reports %v", strict, err, reported)
			}
			// A root cgroup read: reported, nothing narrowed (rev-b LOW-1).
			s.podCgroupID = func(string) (uint64, error) { return 1, nil }
			s.setCgroupWatermark(func(uint32) ([]byte, error) { return []byte("0::/\n"), nil })
			if strict, err := ask(500); strict || err == nil || len(reported) != 2 {
				t.Fatalf("root-cgroup watermark: %v %v, reports %v", strict, err, reported)
			}
			// node-agent's own cgroup is ID 400.
			s.podCgroupID = func(path string) (uint64, error) {
				if path != "/kubepods.slice/node-agent.scope" {
					return 0, fmt.Errorf("no cgroup %s", path)
				}
				return 400, nil
			}
			s.setCgroupWatermark(func(uint32) ([]byte, error) { return []byte("0::/kubepods.slice/node-agent.scope\n"), nil })
			if strict, err := ask(500); strict || err != nil {
				t.Fatalf("a cgroup above the watermark: %v %v, want clear", strict, err)
			}
			for _, cgroup := range []uint64{0, 399, 400} {
				if strict, err := ask(cgroup); strict || !errors.Is(err, sandboxpolicy.ErrPinnedSetsKept) {
					t.Fatalf("cgroup %d at or below the watermark: %v %v, want ErrPinnedSetsKept", cgroup, strict, err)
				}
			}
		})
	}
	// Restart survival that was never enabled has no previous run's marks
	// to read: clear for every cgroup, as before.
	back, _ := fu2RealBackend(t, false)
	if strict, err := back.AdoptedPending(0, soon()); strict || err != nil {
		t.Fatalf("no restart state: %v %v", strict, err)
	}
}

// TestFU2OwnCgroupID: the watermark is the ID of the cgroup node-agent's
// own process is in, read in the host cgroup namespace; a path outside it,
// a missing ID or a read error gives none.
func TestFU2OwnCgroupID(t *testing.T) {
	id := func(path string) (uint64, error) {
		if path == "/a" {
			return 9, nil
		}
		if path == "/zero" {
			return 0, nil
		}
		return 0, errors.New("no such cgroup")
	}
	var pid uint32
	read := func(data string, err error) func(uint32) ([]byte, error) {
		return func(p uint32) ([]byte, error) { pid = p; return []byte(data), err }
	}
	if got, err := ownCgroupID(read("0::/a\n", nil), id); got != 9 || err != nil || pid != uint32(os.Getpid()) {
		t.Fatalf("own cgroup: %d %v (pid %d)", got, err, pid)
	}
	// The root cgroup is no watermark (rev-b LOW-1), even with an ID.
	root := func(path string) (uint64, error) {
		if path == "/" {
			return 1, nil
		}
		return id(path)
	}
	if got, err := ownCgroupID(read("0::/\n", nil), root); got != 0 || err == nil {
		t.Fatalf("the root cgroup as a watermark: %d %v", got, err)
	}
	for _, r := range []func(uint32) ([]byte, error){read("0::/../a\n", nil), read("0::/zero\n", nil), read("0::/b\n", nil), read("", errors.New("EPERM")), read("1:cpu:/a\n", nil)} {
		if got, err := ownCgroupID(r, id); got != 0 || err == nil {
			t.Fatalf("a watermark from a bad read: %d %v", got, err)
		}
	}
	if _, err := ownCgroupID(nil, id); err == nil {
		t.Fatal("no reader")
	}
}

// TestFU2ReproveThroughRealNodeOwner (rev-a MEDIUM on #1176 4802130614,
// end to end): a cgroup queued for a re-proof (ReproveCgroup) is proven by
// the refresh's classification of its pod (Unselected) only once the real
// node owner has Synchronize's sequence for that epoch; until then it stays
// queued.
func TestFU2ReproveThroughRealNodeOwner(t *testing.T) {
	back, _ := fu2RealBackend(t, false)
	s, exec := nriTestService(t)
	s.backend = back
	useNoPolicy(t, s, exec.fakeGateBackend)
	n := s.newNRIGate(back, "/proc")
	if err := s.enableStartGate(t.Context(), startGateSyscalls()); err != nil {
		t.Fatal(err)
	}
	n.gate = s.gate.Load()
	sb := startgate.Sandbox{UID: "pod-uid", Namespace: "ns", Name: "pod", ID: "sb1", CgroupID: 77, CgroupPath: nriTestPodPath}
	if err := n.JoinUnselected(sb); err != nil {
		t.Fatal(err)
	}
	syncSeq := n.ClassificationSeq(t.Context())
	n.SetNRISynced(1, nil)
	n.ReproveCgroup(1, sb)
	queued := func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		_, ok := n.reprove[77]
		return ok
	}
	n.reclassifyUnbound(t.Context(), nil, syncSeq)
	if !queued() {
		t.Fatal("proven without Synchronize's sequence")
	}
	n.SetNRISyncSeq(1, syncSeq)
	n.reclassifyUnbound(t.Context(), nil, syncSeq)
	if queued() {
		t.Fatal("not proven at Synchronize's sequence")
	}
}

// fu2Prover answers ProveNRICgroup with answer and records the calls.
type fu2Prover struct {
	*nriTestBackend
	mu     sync.Mutex
	calls  []string
	answer bool
	// busy names the cgroups whose gate is busy until the deadline
	// (false), and deadlines records the deadline of each call.
	busy      map[uint64]bool
	deadlines []time.Time
}

func (p *fu2Prover) ProveNRICgroup(epoch, cgroup uint64, seq sandboxpolicy.Seq, deadline time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, fmt.Sprintf("%d:%d:%d/%d", epoch, cgroup, seq.Config, seq.Input))
	p.deadlines = append(p.deadlines, deadline)
	return p.answer && !p.busy[cgroup]
}

func (p *fu2Prover) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.calls)
}

// TestFU2ReproveRules (rev-a MEDIUM on #1176 4802130614): the re-proof
// proves only what Synchronize would have: an Unselected pod, or a
// Selected one with no section and not Strict, that the gate holds no mark
// for. Anything else stays queued; an item of an older Synchronize, or of
// a pod the gate no longer has, is dropped unasked.
func TestFU2ReproveRules(t *testing.T) {
	setup := func(t *testing.T, policy func(*Service, *nriTestBackend)) (*nriGate, *fu2Prover, startgate.Sandbox) {
		s, backend := nriTestService(t)
		if policy != nil {
			policy(s, backend)
		}
		n := readyNRIGate(t, s, backend)
		prover := &fu2Prover{nriTestBackend: backend, answer: true}
		n.sync = prover
		sb, err := n.Sandbox(nriTestPod("sb1", 42))
		if err != nil {
			t.Fatal(err)
		}
		n.SetNRISynced(1, nil)
		return n, prover, sb
	}
	queued := func(n *nriGate) bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		_, ok := n.reprove[77]
		return ok
	}
	unselected := func(s *Service, b *nriTestBackend) { useNoPolicy(t, s, b.fakeGateBackend) }
	audit := func(s *Service, b *nriTestBackend) { useAuditPolicy(t, s, b.fakeGateBackend) }
	auditSources := func(s *Service, b *nriTestBackend) {
		c3UsePolicies(t, s, b.fakeGateBackend, fu2Mode(fu2SourcesPolicy(), "audit"))
	}
	for _, tc := range []struct {
		name   string
		policy func(*Service, *nriTestBackend)
		mark   bool // the gate holds a mark of the pod
		answer bool
		proven bool
	}{
		{name: "unselected", policy: unselected, answer: true, proven: true},
		{name: "audit sectionless", policy: auditSources, answer: true, proven: true},
		{name: "unselected, the backend refuses", policy: unselected},
		{name: "strict with a section", answer: true},
		{name: "audit with a section", policy: audit, answer: true},
		{name: "strict sources", policy: func(s *Service, b *nriTestBackend) { c3UsePolicies(t, s, b.fakeGateBackend, fu2SourcesPolicy()) }, answer: true},
		{name: "unselected, a mark held", policy: unselected, mark: true, answer: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, prover, sb := setup(t, tc.policy)
			prover.answer = tc.answer
			if tc.mark {
				n.gate.podMu.Lock()
				n.gate.sent["pod-uid"] = []uint64{77}
				n.gate.podMu.Unlock()
			}
			if err := n.JoinUnselected(sb); err != nil {
				t.Fatal(err)
			}
			n.ReproveCgroup(1, sb)
			n.reclassifyUnbound(t.Context(), nil, sandboxpolicy.Seq{})
			if queued(n) == tc.proven {
				t.Fatalf("queued %v, calls %v, classification %+v", queued(n), prover.calls, n.Classify(t.Context(), fu2Req))
			}
			wantCalls := 0
			if tc.proven || tc.policy != nil && !tc.mark && !tc.answer {
				wantCalls = 1
			}
			if prover.count() != wantCalls {
				t.Fatalf("ProveNRICgroup calls %v, want %d", prover.calls, wantCalls)
			}
		})
	}
	// rev-b LOW-4: an exempt pod that a policy selects (ExemptButSelected,
	// class Unselected) is proven as Synchronize proves it.
	t.Run("exempt but selected", func(t *testing.T) {
		n, prover, sb := setup(t, nil)
		n.source.ExemptionKey = "sandbox.kubescape.io/exempt"
		sb.Annotations = map[string]string{"sandbox.kubescape.io/exempt": "true"}
		c := n.Classify(t.Context(), sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: sb.UID, Namespace: sb.Namespace, Name: sb.Name, Annotations: sb.Annotations}})
		if c.Class != sandboxpolicy.PodUnselected || !c.Exempt || !c.ExemptButSelected {
			t.Fatalf("setup: exempt classification %+v", c)
		}
		if err := n.JoinUnselected(sb); err != nil {
			t.Fatal(err)
		}
		n.ReproveCgroup(1, sb)
		n.reclassifyUnbound(t.Context(), nil, sandboxpolicy.Seq{})
		if queued(n) || prover.count() != 1 {
			t.Fatalf("an ExemptButSelected pod: queued %v, calls %v", queued(n), prover.calls)
		}
	})
	t.Run("older synchronize", func(t *testing.T) {
		n, prover, sb := setup(t, unselected)
		if err := n.JoinUnselected(sb); err != nil {
			t.Fatal(err)
		}
		n.ReproveCgroup(1, sb)
		n.SetNRISynced(2, nil)
		n.reclassifyUnbound(t.Context(), nil, sandboxpolicy.Seq{})
		if queued(n) || prover.count() != 0 {
			t.Fatalf("an older Synchronize's item: queued %v, calls %v", queued(n), prover.calls)
		}
	})
	t.Run("pod gone", func(t *testing.T) {
		n, prover, sb := setup(t, unselected)
		n.ReproveCgroup(1, sb)
		n.reclassifyUnbound(t.Context(), nil, sandboxpolicy.Seq{})
		if queued(n) || prover.count() != 0 {
			t.Fatalf("a pod with no gate entry: queued %v, calls %v", queued(n), prover.calls)
		}
	})
	t.Run("no cgroup", func(t *testing.T) {
		n, _, sb := setup(t, unselected)
		sb.CgroupID = 0
		n.ReproveCgroup(1, sb)
		n.mu.Lock()
		defer n.mu.Unlock()
		if len(n.reprove) != 0 {
			t.Fatalf("cgroup 0 queued: %v", n.reprove)
		}
	})
}

// fu2SectionDownBackend fails MarkPod, BindPodsAt and UnmarkPod, writing
// nothing, while down() holds, as a section whose instance is not ready
// (the S5b review v2 probe P1's backend).
type fu2SectionDownBackend struct {
	*nriTestBackend
	down func() bool
}

func (b *fu2SectionDownBackend) MarkPod(ctx context.Context, pod sandboxpolicy.PodBinding, seq sandboxpolicy.Seq) []sandboxpolicy.PodSectionResult {
	if b.down() {
		b.record("MarkPod down")
		return []sandboxpolicy.PodSectionResult{{Section: sandboxpolicy.SectionPrivilege, Strict: strictPlan(pod.Plan), Err: errors.New("privilege: instance not ready")}}
	}
	return b.nriTestBackend.MarkPod(ctx, pod, seq)
}

func (b *fu2SectionDownBackend) BindPodsAt(ctx context.Context, pods []sandboxpolicy.PodBinding, seq sandboxpolicy.Seq) error {
	if b.down() {
		b.record("BindPodsAt down")
		return errors.New("privilege: instance not ready")
	}
	return b.nriTestBackend.BindPodsAt(ctx, pods, seq)
}

func (b *fu2SectionDownBackend) UnmarkPod(ctx context.Context, uid types.UID, cgroup uint64, seq sandboxpolicy.Seq) error {
	if b.down() {
		b.record("UnmarkPod down")
		return errors.New("privilege: instance not ready")
	}
	return b.nriTestBackend.UnmarkPod(ctx, uid, cgroup, seq)
}

// TestFU2WriteFailStrengthenViaMerge (S5b review v2 C1, probe P1 ported):
// an NRI-only Audit-marked pod whose policy turns enforce while its section
// is down (MarkPod and BindPodsAt fail and write nothing) is Strict on the
// first refresh after the section recovers, whatever the outage, because
// merge resends the stored plan; the reclassification's own retry may
// still be far off. The refresh sequence is the realistic one, equal to
// the reclassification's classification sequence.
func TestFU2WriteFailStrengthenViaMerge(t *testing.T) {
	for _, outage := range []time.Duration{10 * time.Second, 45 * time.Second, 85 * time.Second, 150 * time.Second} {
		start := time.Unix(1_000_000, 0)
		clock := start
		s, backend := nriTestService(t)
		useAuditPolicy(t, s, backend)
		n := readyNRIGate(t, s, backend)
		s.nriGate = n
		n.now = func() time.Time { return clock }
		c := n.Classify(t.Context(), fu2Req)
		sb, err := n.Sandbox(nriTestPod("sb1", 42))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil {
			t.Fatal(err)
		}
		idx := s.pods.Core().V1().Pods().Informer().GetIndexer()
		_ = idx.Delete(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod", Namespace: "ns", UID: "pod-uid"}})
		n.gate.backend = &fu2SectionDownBackend{nriTestBackend: backend, down: func() bool { return clock.Sub(start) < outage }}
		fresh, _ := nriTestService(t)
		s.Controller = fresh.Controller // enforce
		s.inputEpoch.Add(1)
		c2 := n.Classify(t.Context(), fu2Req)
		if !c2.Strict {
			t.Fatalf("classification %+v", c2)
		}
		seq := c2.Seq
		s.podSeq = &seq
		at := time.Duration(-1)
		for range 80 {
			s.bindPodPlans(context.Background(), nil, nil, nil, nil, false)
			if strictRecordV4(backend) {
				at = clock.Sub(start)
				break
			}
			clock = clock.Add(5 * time.Second)
		}
		if at != outage {
			t.Fatalf("outage %v: Strict at +%v, want +%v (the first refresh after recovery)", outage, at, outage)
		}
	}
}

// TestFU2UnknownFlapKeepsBackoff (S5b review v2 C2, probe P2 ported to
// an Audit write, which backs off): an NRI-only pod whose GET fails on
// every other refresh and whose Audit mark keeps failing at one sequence
// is written on the backoff schedule, as for a steady failure, not on every
// refresh where the GET answers: an Unknown leaves the schedule alone.
// Unknown itself is still never delayed: the pod is classified (a GET) on
// every refresh.
func TestFU2UnknownFlapKeepsBackoff(t *testing.T) {
	start := time.Unix(1_000_000, 0)
	clock := start
	s, backend := nriTestService(t)
	c3UsePolicies(t, s, backend.fakeGateBackend, c3Policy("audit", "audit", "chroot", nil))
	n := readyNRIGate(t, s, backend)
	s.nriGate = n
	n.now = func() time.Time { return clock }
	c := n.Classify(t.Context(), fu2Req)
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil {
		t.Fatal(err)
	}
	idx := s.pods.Core().V1().Pods().Informer().GetIndexer()
	_ = idx.Delete(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod", Namespace: "ns", UID: "pod-uid"}})
	var gets atomic.Int32
	fu2GetReactor(s, func() bool {
		gets.Add(1)
		return (clock.Sub(start)/(5*time.Second))%2 == 1
	})
	c3UsePolicies(t, s, backend.fakeGateBackend, c3Policy("audit", "audit", "mount", nil))
	s.inputEpoch.Add(1)
	c2 := n.Classify(t.Context(), fu2Req)
	if c2.Class != sandboxpolicy.PodSelected || c2.Strict {
		t.Fatalf("setup: changed Audit classification %+v", c2)
	}
	seq := sandboxpolicy.Seq{Config: c2.Seq.Config + 100, Input: s.inputEpoch.Load()}
	s.podSeq = &seq
	backend.mu.Lock()
	backend.markErr = errors.New("privilege: instance not ready")
	backend.mu.Unlock()
	gets.Store(0)
	before := backend.count("MarkPod")
	// Each refresh is checked against the schedule it starts with (PR
	// #1231 CodeRabbit 4813351904): no write while the backoff holds, and
	// a write on every refresh whose GET answers once it is due.
	waited := false
	for i := range 30 {
		p := v4Payload(n)
		up := (clock.Sub(start)/(5*time.Second))%2 == 0
		holding := p.fails > 0 && clock.Before(p.retryAt)
		tries := backend.count("MarkPod")
		s.bindPodPlans(context.Background(), nil, nil, nil, nil, false)
		tried := backend.count("MarkPod") > tries
		if tried && holding {
			t.Fatalf("refresh %d at +%v: a write while the backoff holds until +%v", i, clock.Sub(start), p.retryAt.Sub(start))
		}
		if up && !holding && !tried {
			t.Fatalf("refresh %d at +%v: the GET answered and the write was due (fails %d, retry +%v), but no write", i, clock.Sub(start), p.fails, p.retryAt.Sub(start))
		}
		if tried && p.fails > 1 {
			waited = true // a retry that came after a wait
		}
		clock = clock.Add(5 * time.Second)
	}
	if !waited {
		t.Fatal("no write resumed after a backoff expired")
	}
	marks := backend.count("MarkPod") - before
	t.Logf("30 refreshes over 150 s, GET down on every other one: MarkPod %d, GETs %d", marks, gets.Load())
	// A steady failure gives 5 to 7 writes over 150 s (TestReviewV4Section
	// FailureBacksOff); clearing on Unknown gave 15.
	if marks > 7 {
		t.Fatalf("an alternating Unknown defeats the backoff: %d MarkPod over 150 s, want at most 7", marks)
	}
	if gets.Load() < 30 {
		t.Fatalf("Unknown was delayed: %d GETs over 30 refreshes", gets.Load())
	}
}

// fu2GetReactor fails the pod GETs while down() holds.
func fu2GetReactor(s *Service, down func() bool) {
	s.options.Kubernetes.(*kubefake.Clientset).PrependReactor("get", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		if down() {
			return true, nil, errors.New("transient API error")
		}
		return false, nil, nil
	})
}

// TestFU2HoldRefusesWhileABindRuns (PR #1231 Copilot 4811942032): a
// refresh's BindPodsAt of the pod has started (it may already have
// replaced the pod's mark) and blocks; a hold that expires meanwhile must
// not return its cached read-back: no confirmations, errCommittedAfterRead,
// so the create is refused.
func TestFU2HoldRefusesWhileABindRuns(t *testing.T) {
	s, backend := nriTestService(t)
	n := readyNRIGate(t, s, backend)
	s.nriGate = n
	c := n.Classify(t.Context(), fu2Req)
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil {
		t.Fatal(err)
	}
	s.podSeq = &c.Seq
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	backend.onBindAt = func() { once.Do(func() { close(entered); <-release }) }
	type held struct {
		confs []sandboxpolicy.PodSectionConfirmation
		err   error
	}
	done := make(chan held, 1)
	// Another plan than the record's: never Confirmed, so the hold runs to
	// its deadline.
	other := selected(c.Seq, gatePolicy("p9", api.ModeEnforce))
	go func() {
		confs, err := n.gate.HoldUntilConfirmed(t.Context(), "pod-uid", "sb1", other, time.Now().Add(400*time.Millisecond))
		done <- held{confs, err}
	}()
	for wait := time.Now().Add(5 * time.Second); backend.count("ConfirmPod") == 0; {
		if time.Now().After(wait) {
			t.Fatal("setup: the hold never read back")
		}
		time.Sleep(time.Millisecond)
	}
	bound := make(chan struct{})
	go func() {
		defer close(bound)
		s.bindPodPlans(context.Background(), nil, nil, nil, nil, false)
	}()
	<-entered
	h := <-done
	close(release)
	<-bound
	n.gate.wait()
	if len(h.confs) != 0 || !errors.Is(h.err, errCommittedAfterRead) {
		t.Fatalf("a hold that expired while a bind of the pod ran: %+v %v, want no confirmations and errCommittedAfterRead", h.confs, h.err)
	}
	n.gate.podMu.Lock()
	left := len(n.gate.writing)
	n.gate.podMu.Unlock()
	if left != 0 {
		t.Fatalf("writes left in flight after the bind returned: %d", left)
	}
}

// TestFU2ReproveRotates (PR #1231 Copilot 4811942065): a queued cgroup
// whose pod lookup takes the whole re-proof budget does not starve the
// rest of the queue: the next pass resumes after it, so the later cgroups
// are proven within two refreshes, and the slow one is still tried. The
// budget runs on the gate's clock, which the slow lookup moves past it, so
// no wall time decides the outcome (rev-b MEDIUM: a 50 ms budget flaked
// under -race).
func TestFU2ReproveRotates(t *testing.T) {
	s, backend := nriTestService(t)
	kube := s.options.Kubernetes.(*kubefake.Clientset)
	for _, name := range []string{"pod-b", "pod-c"} {
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns", UID: types.UID(name + "-uid")}, Spec: corev1.PodSpec{NodeName: "node", Containers: []corev1.Container{{Name: "app"}}}}
		if err := kube.Tracker().Add(pod); err != nil {
			t.Fatal(err)
		}
	}
	var clock atomic.Int64 // the gate's clock, in nanoseconds
	clock.Store(time.Unix(1_000_000, 0).UnixNano())
	var slowGets atomic.Int32
	kube.PrependReactor("get", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.(k8stesting.GetAction).GetName() != "pod-a" {
			return false, nil, nil
		}
		// A lookup that takes twice the budget.
		slowGets.Add(1)
		clock.Add(int64(2 * reclassifyBudget))
		return true, nil, errors.New("slow API")
	})
	useNoPolicy(t, s, backend.fakeGateBackend)
	n := readyNRIGate(t, s, backend)
	n.now = func() time.Time { return time.Unix(0, clock.Load()) }
	prover := &fu2Prover{nriTestBackend: backend, answer: true}
	n.sync = prover
	n.SetNRISynced(1, nil)
	for i, name := range []string{"pod-a", "pod-b", "pod-c"} {
		sb := startgate.Sandbox{UID: types.UID(name + "-uid"), Namespace: "ns", Name: name, ID: "sb-" + name, CgroupID: uint64(10 * (i + 1)), CgroupPath: "/kubepods/" + name}
		if err := n.JoinUnselected(sb); err != nil {
			t.Fatal(err)
		}
		n.ReproveCgroup(1, sb)
	}
	queued := func(cgroup uint64) bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		_, ok := n.reprove[cgroup]
		return ok
	}
	n.reclassifyUnbound(t.Context(), nil, sandboxpolicy.Seq{})
	if slowGets.Load() != 1 || !queued(10) || !queued(20) || !queued(30) {
		t.Fatalf("the first pass: %d slow lookups, queued 10 %v, 20 %v, 30 %v; want 1 and all queued (the budget went on the first)", slowGets.Load(), queued(10), queued(20), queued(30))
	}
	n.reclassifyUnbound(t.Context(), nil, sandboxpolicy.Seq{})
	if queued(20) || queued(30) || !queued(10) {
		t.Fatalf("after 2 refreshes: queued 10 %v, 20 %v, 30 %v (calls %v); want only the slow 10", queued(10), queued(20), queued(30), prover.calls)
	}
	if slowGets.Load() != 2 {
		t.Fatalf("the slow cgroup was not tried again after the rest: %d lookups, want 2", slowGets.Load())
	}
}

// fu2BlockBackend blocks MarkPod or UnmarkPod (block names which) after
// the inner write, until release is closed: a write that changed the pod
// and has not returned.
type fu2BlockBackend struct {
	*fakeGateBackend
	block            string
	entered, release chan struct{}
	once             sync.Once
}

func (b *fu2BlockBackend) hold(call string) {
	if b.block == call {
		b.once.Do(func() { close(b.entered); <-b.release })
	}
}

func (b *fu2BlockBackend) MarkPod(ctx context.Context, pod sandboxpolicy.PodBinding, seq sandboxpolicy.Seq) []sandboxpolicy.PodSectionResult {
	res := b.fakeGateBackend.MarkPod(ctx, pod, seq)
	b.hold("MarkPod")
	return res
}

func (b *fu2BlockBackend) UnmarkPod(ctx context.Context, uid types.UID, cgroup uint64, seq sandboxpolicy.Seq) error {
	err := b.fakeGateBackend.UnmarkPod(ctx, uid, cgroup, seq)
	b.hold("UnmarkPod")
	return err
}

// TestFU2HoldRefusesWhileAGateWriteRuns (PR #1231 Copilot 4811942032): a
// mark or unmark job of the pod that wrote and has not returned keeps a
// hold that expires meanwhile from returning its cached read-back.
func TestFU2HoldRefusesWhileAGateWriteRuns(t *testing.T) {
	for _, call := range []string{"MarkPod", "UnmarkPod"} {
		t.Run(call, func(t *testing.T) {
			b := &fu2BlockBackend{fakeGateBackend: newFakeGateBackend(), entered: make(chan struct{}), release: make(chan struct{})}
			g := newPodGate(t.Context(), b, nil)
			c := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce))
			if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), c, soon()); err != nil {
				t.Fatal(err)
			}
			b.block = call
			type held struct {
				confs []sandboxpolicy.PodSectionConfirmation
				err   error
			}
			done := make(chan held, 1)
			other := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p9", api.ModeEnforce))
			go func() {
				confs, err := g.HoldUntilConfirmed(t.Context(), "pod-uid", "sb1", other, time.Now().Add(300*time.Millisecond))
				done <- held{confs, err}
			}()
			for wait := time.Now().Add(5 * time.Second); b.count("ConfirmPod") == 0; {
				if time.Now().After(wait) {
					t.Fatal("setup: the hold never read back")
				}
				time.Sleep(time.Millisecond)
			}
			next := sandboxpolicy.Seq{Config: 2, Input: 2}
			go func() {
				if call == "MarkPod" {
					_, _ = g.JoinAndMark(context.Background(), testSandbox("sb1"), selected(next, gatePolicy("p1", api.ModeAudit)), time.Now().Add(5*time.Second))
				} else {
					_ = g.Unmark(context.Background(), testSandbox("sb1"), next, time.Now().Add(5*time.Second))
				}
			}()
			<-b.entered
			h := <-done
			close(b.release)
			g.wait()
			if len(h.confs) != 0 || !errors.Is(h.err, errCommittedAfterRead) {
				t.Fatalf("a hold that expired while a %s of the pod ran: %+v %v", call, h.confs, h.err)
			}
		})
	}
}

// TestFU2ReproveBusyGateStaysQueued (PR #1231 Copilot 4812087571): the
// re-proof pass gives the prover the wall-clock end of its budget, and a
// cgroup whose gate is busy until then stays queued while the pass goes on
// with the later cgroups.
func TestFU2ReproveBusyGateStaysQueued(t *testing.T) {
	s, backend := nriTestService(t)
	kube := s.options.Kubernetes.(*kubefake.Clientset)
	for _, name := range []string{"pod-a", "pod-b", "pod-c"} {
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns", UID: types.UID(name + "-uid")}, Spec: corev1.PodSpec{NodeName: "node", Containers: []corev1.Container{{Name: "app"}}}}
		if err := kube.Tracker().Add(pod); err != nil {
			t.Fatal(err)
		}
	}
	useNoPolicy(t, s, backend.fakeGateBackend)
	n := readyNRIGate(t, s, backend)
	prover := &fu2Prover{nriTestBackend: backend, answer: true, busy: map[uint64]bool{10: true}}
	n.sync = prover
	n.SetNRISynced(1, nil)
	for i, name := range []string{"pod-a", "pod-b", "pod-c"} {
		sb := startgate.Sandbox{UID: types.UID(name + "-uid"), Namespace: "ns", Name: name, ID: "sb-" + name, CgroupID: uint64(10 * (i + 1)), CgroupPath: "/kubepods/" + name}
		if err := n.JoinUnselected(sb); err != nil {
			t.Fatal(err)
		}
		n.ReproveCgroup(1, sb)
	}
	start := time.Now()
	n.reclassifyUnbound(t.Context(), nil, sandboxpolicy.Seq{})
	n.mu.Lock()
	_, q10 := n.reprove[10]
	left := len(n.reprove)
	n.mu.Unlock()
	if !q10 || left != 1 {
		t.Fatalf("a busy gate: queued 10 %v, %d left (calls %v); want only 10", q10, left, prover.calls)
	}
	prover.mu.Lock()
	defer prover.mu.Unlock()
	for _, d := range prover.deadlines {
		if d.IsZero() || d.Before(start) || d.After(time.Now().Add(reclassifyBudget)) {
			t.Fatalf("prove deadline %v, want within the pass's %v budget from %v", d, reclassifyBudget, start)
		}
	}
}

// fu2StaleConfirmBackend commits the pod (as a refresh's bind returning),
// or starts a write of it and leaves it running, after the first
// read-backs (stale of them), once the read is done and before the hold
// uses it.
type fu2StaleConfirmBackend struct {
	*fakeGateBackend
	gate   *podGate
	stale  int
	start  bool // start a write that stays running, instead of a commit
	reads  int
	opened bool
}

func (b *fu2StaleConfirmBackend) ConfirmPod(uid types.UID, cgroupID uint64, plan sandboxpolicy.Plan) []sandboxpolicy.PodSectionConfirmation {
	res := b.fakeGateBackend.ConfirmPod(uid, cgroupID, plan)
	b.reads++
	if b.reads <= b.stale {
		pods := []sandboxpolicy.PodBinding{{PodUID: uid}}
		if b.start {
			if !b.opened {
				b.gate.beginWrites(pods)
				b.opened = true
			}
		} else {
			b.gate.afterBind(pods, b.gate.releases)
		}
	}
	return res
}

// TestFU2ConfirmedHoldIsCurrent (PR #1231 Copilot 4812211330): a Confirmed
// read-back is admitted only while it is current. A commit that lands after
// the read and before the hold uses it makes the hold read again (admitted
// on the fresh read); one after every read, or a write still running,
// refuses at the deadline with no confirmations.
func TestFU2ConfirmedHoldIsCurrent(t *testing.T) {
	for _, tc := range []struct {
		name      string
		stale     int
		start     bool
		wantReads int // at least
		admitted  bool
	}{
		{name: "current", wantReads: 1, admitted: true},
		{name: "a commit after the first read", stale: 1, wantReads: 2, admitted: true},
		{name: "a commit after every read", stale: 1 << 30, wantReads: 2},
		{name: "a write still running", stale: 1 << 30, start: true, wantReads: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &fu2StaleConfirmBackend{fakeGateBackend: newFakeGateBackend(), stale: tc.stale, start: tc.start}
			g := newPodGate(t.Context(), b, nil)
			b.gate = g
			c := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce))
			if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), c, soon()); err != nil {
				t.Fatal(err)
			}
			confs, err := g.HoldUntilConfirmed(t.Context(), "pod-uid", "sb1", c, time.Now().Add(150*time.Millisecond))
			g.wait()
			if b.opened {
				b.gate.endWrites([]sandboxpolicy.PodBinding{{PodUID: "pod-uid"}})
			}
			if b.count("ConfirmPod") < tc.wantReads {
				t.Fatalf("%d read-backs, want at least %d", b.count("ConfirmPod"), tc.wantReads)
			}
			if tc.admitted {
				if err != nil || len(confs) != 1 || confs[0].State != sandboxpolicy.PodSectionConfirmed {
					t.Fatalf("hold: %+v %v, want Confirmed", confs, err)
				}
				return
			}
			if len(confs) != 0 || !errors.Is(err, errCommittedAfterRead) {
				t.Fatalf("hold: %+v %v, want no confirmations and errCommittedAfterRead", confs, err)
			}
		})
	}
}

// TestFU2ReproveKeepsTheNewerEpoch (PR #1231 CodeRabbit 4813351911): a
// removal still in flight from an older connection must not replace the
// item a newer Synchronize queued for the same cgroup; one of an equal or
// newer epoch replaces it.
func TestFU2ReproveKeepsTheNewerEpoch(t *testing.T) {
	s, backend := nriTestService(t)
	n := readyNRIGate(t, s, backend)
	sb := startgate.Sandbox{UID: "pod-uid", Namespace: "ns", Name: "pod", ID: "sb1", CgroupID: 77}
	epoch := func() uint64 {
		n.mu.Lock()
		defer n.mu.Unlock()
		return n.reprove[77].epoch
	}
	n.ReproveCgroup(2, sb)
	n.ReproveCgroup(1, sb)
	if got := epoch(); got != 2 {
		t.Fatalf("an older epoch replaced the newer item: epoch %d, want 2", got)
	}
	n.ReproveCgroup(3, sb)
	if got := epoch(); got != 3 {
		t.Fatalf("a newer epoch did not replace the item: epoch %d, want 3", got)
	}
}

// TestFU2KeepEntryIsReclassifiedRaiseOnly (PR #1231 rev-b MEDIUM-3): a pod
// the refresh lists only as a keep entry (Plan{}, for example while a
// binding error makes its listing's inputs lag a new Strict policy) is
// still reclassified (reclassifyNRIPods: bound only for a pod listed with
// a plan), and its Audit mark is raised to Strict at once. A keep-entry
// pod is never unmarked or lowered by it: an Unselected or an Audit
// classification leaves its mark. A pod listed with a plan is not
// reclassified.
func TestFU2KeepEntryIsReclassifiedRaiseOnly(t *testing.T) {
	keepEntry := []sandboxpolicy.PodBinding{{PodUID: "pod-uid", Namespace: "ns", PodName: "pod"}}
	setup := func(t *testing.T) (*Service, *nriTestBackend, *nriGate) {
		s, backend := nriTestService(t)
		useAuditPolicy(t, s, backend.fakeGateBackend)
		n := readyNRIGate(t, s, backend)
		s.nriGate = n
		sb, err := n.Sandbox(nriTestPod("sb1", 42))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := n.JoinAndMark(t.Context(), sb, n.Classify(t.Context(), fu2Req), soon()); err != nil {
			t.Fatal(err)
		}
		if strictRecordV4(backend) {
			t.Fatal("setup: the pod is Strict-marked under the Audit policy")
		}
		return s, backend, n
	}
	next := func(t *testing.T, s *Service, n *nriGate) {
		s.inputEpoch.Add(1)
		seq := n.Classify(t.Context(), fu2Req).Seq
		s.podSeq = &seq
	}
	t.Run("a new Strict policy raises the keep entry", func(t *testing.T) {
		s, backend, n := setup(t)
		fresh, _ := nriTestService(t)
		s.Controller = fresh.Controller // enforce
		next(t, s, n)
		s.reclassifyNRIPods(t.Context(), keepEntry, false)
		if !strictRecordV4(backend) {
			t.Fatalf("the keep-entry pod was not raised to Strict: %v", backend.calls)
		}
	})
	t.Run("a pod listed with a plan is not reclassified", func(t *testing.T) {
		s, backend, n := setup(t)
		fresh, _ := nriTestService(t)
		s.Controller = fresh.Controller
		next(t, s, n)
		before := backend.count("MarkPod")
		listed := []sandboxpolicy.PodBinding{{PodUID: "pod-uid", Plan: sandboxpolicy.Plan{Policies: []sandboxpolicy.CompiledPolicy{gatePolicy("p1", api.ModeEnforce)}}}}
		s.reclassifyNRIPods(t.Context(), listed, false)
		if backend.count("MarkPod") != before {
			t.Fatalf("a pod listed with a plan was reclassified: %v", backend.calls)
		}
	})
	t.Run("never unmarked or lowered", func(t *testing.T) {
		for name, policy := range map[string]func(*Service, *nriTestBackend){
			"unselected": func(s *Service, b *nriTestBackend) { useNoPolicy(t, s, b.fakeGateBackend) },
			"audit":      func(s *Service, b *nriTestBackend) { useAuditPolicy(t, s, b.fakeGateBackend) },
		} {
			s, backend, n := setup(t)
			policy(s, backend)
			next(t, s, n)
			marks, unmarks := backend.count("MarkPod"), backend.count("UnmarkPod")
			s.reclassifyNRIPods(t.Context(), keepEntry, false)
			if backend.count("UnmarkPod") != unmarks || backend.count("MarkPod") != marks || !n.HoldsMark("pod-uid") {
				t.Fatalf("%s: a keep-entry pod was unmarked or rewritten: %v", name, backend.calls)
			}
		}
	})
}
