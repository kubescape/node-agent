package integration

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	nriapi "github.com/containerd/nri/pkg/api"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes/fake"
)

const (
	s8aID       = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	s8aCgroup   = nriTestPodPath + "/cri-containerd-" + s8aID + ".scope"
	s8aPID      = uint32(4242)
	s8aMountNS  = uint64(4026532001)
	s8aCgroupID = uint64(9001)
)

// s8aStarter is a fake execStarter: the init's /proc identity, and a bind
// that records what it was given.
type s8aStarter struct {
	mu      sync.Mutex
	ticks   []string // startTicks answers in order; the last repeats
	calls   int
	bound   []sandboxpolicy.Binding
	classes []sandboxpolicy.PodClassification
	result  sandboxpolicy.StartingResult
	bindErr error
	delay   time.Duration
	// censused records PrepareUnbound's bindings; censusErr answers it.
	censused  []sandboxpolicy.Binding
	censusErr error
	// noFence: no exec fence is configured.
	noFence bool
}

func (f *s8aStarter) starter() *execStarter {
	return &execStarter{
		readCgroup: func(pid uint32) ([]byte, error) {
			if pid != s8aPID {
				return nil, fs.ErrNotExist
			}
			return []byte("0::" + s8aCgroup + "\n"), nil
		},
		cgroupID: func(path string) (uint64, error) {
			if path != s8aCgroup {
				return 0, fs.ErrNotExist
			}
			return s8aCgroupID, nil
		},
		startTicks: func(uint32) (string, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			t := f.ticks[min(f.calls, len(f.ticks)-1)]
			f.calls++
			return t, nil
		},
		mountNamespace: func(uint32) (uint64, error) { return s8aMountNS, nil },
		bind: func(ctx context.Context, b sandboxpolicy.Binding, class sandboxpolicy.PodClassification, deadline time.Time) (sandboxpolicy.StartingResult, error) {
			f.mu.Lock()
			f.bound = append(f.bound, b)
			f.classes = append(f.classes, class)
			res, err, delay := f.result, f.bindErr, f.delay
			f.mu.Unlock()
			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-ctx.Done():
				}
			}
			return res, err
		},
		census: func(ctx context.Context, b sandboxpolicy.Binding, deadline time.Time) error {
			f.mu.Lock()
			f.censused = append(f.censused, b)
			err, delay := f.censusErr, f.delay
			f.mu.Unlock()
			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-ctx.Done():
				}
			}
			return err
		},
		fenceActive:     func() bool { return false },
		fenceConfigured: func() bool { return !f.noFence },
	}
}

func s8aGate(t *testing.T) (*Service, *nriGate) {
	t.Helper()
	s, backend := nriTestService(t)
	n := s.newNRIGate(backend, "/proc")
	s.pods.Core().V1().Pods().Lister()
	s.namespaces.Core().V1().Namespaces().Lister()
	s.pods.Start(t.Context().Done())
	s.pods.WaitForCacheSync(t.Context().Done())
	return s, n
}

func s8aSandbox() startgate.Sandbox {
	return startgate.Sandbox{UID: "pod-uid", Namespace: "ns", Name: "pod", ID: "sb1", CgroupID: 77, CgroupPath: nriTestPodPath}
}

func s8aContainer() *nriapi.Container {
	return &nriapi.Container{Id: s8aID, Name: "app", Pid: s8aPID}
}

// TestS8aBindExecBuildsVerifiedBinding: the binding comes from the NRI
// payload, the informer and /proc; it is registered before the bind, which
// is the only confirmation.
func TestS8aBindExecBuildsVerifiedBinding(t *testing.T) {
	s, n := s8aGate(t)
	f := &s8aStarter{ticks: []string{"100"}, result: sandboxpolicy.StartingResult{Confirmed: true}}
	s.execStart = f.starter()
	res, err := n.BindExec(t.Context(), s8aSandbox(), s8aContainer(), "containerd", sandboxpolicy.PodClassification{}, time.Now().Add(time.Second))
	if err != nil || !res.Confirmed {
		t.Fatalf("BindExec = %+v, %v", res, err)
	}
	want := sandboxpolicy.Binding{Runtime: "containerd", ContainerID: s8aID, CgroupPath: s8aCgroup, CgroupID: s8aCgroupID, PID: s8aPID, MountNamespace: s8aMountNS, PodUID: "pod-uid", Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular"}
	if len(f.bound) != 1 || !sameStartIdentity(f.bound[0], want) {
		t.Fatalf("bound %+v, want %+v", f.bound, want)
	}
	if !s.prestart.matches(want) {
		t.Fatal("the binding is not in the prestart registry")
	}
	other := want
	other.PID++
	if s.prestart.matches(other) {
		t.Fatal("the registry matches another PID")
	}
	n.RemoveContainer(s8aContainer())
	if s.prestart.len() != 0 {
		t.Fatal("RemoveContainer kept the entry")
	}
}

// TestS8aBindExecPassesClassification (rev-d LOW-2): the bind gets the
// admission's classification unchanged, Strict or not: its ConfigDigest,
// LabelsDigest and Strict decide whether the bind is stale.
func TestS8aBindExecPassesClassification(t *testing.T) {
	for _, strict := range []bool{false, true} {
		t.Run(fmt.Sprintf("strict %t", strict), func(t *testing.T) {
			s, n := s8aGate(t)
			f := &s8aStarter{ticks: []string{"100"}, result: sandboxpolicy.StartingResult{Confirmed: true}}
			s.execStart = f.starter()
			class := sandboxpolicy.PodClassification{Class: sandboxpolicy.PodSelected, Exec: true, Strict: strict, ConfigDigest: [32]byte{1, 2, 3}, LabelsDigest: [32]byte{4, 5, 6}}
			if res, err := n.BindExec(t.Context(), s8aSandbox(), s8aContainer(), "containerd", class, time.Now().Add(time.Second)); err != nil || !res.Confirmed {
				t.Fatalf("BindExec = %+v, %v", res, err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.classes) != 1 || f.classes[0].ConfigDigest != class.ConfigDigest || f.classes[0].LabelsDigest != class.LabelsDigest || f.classes[0].Strict != class.Strict {
				t.Fatalf("bind got classifications %+v, want %+v", f.classes, class)
			}
		})
	}
}

// TestS8bPrepareUnbound (LOW-P1): the census of a container admitted
// without its bind gets the verified binding (NRI payload, informer, /proc),
// adds nothing to the prestart registry, passes the census error on, and
// returns by the deadline.
func TestS8bPrepareUnbound(t *testing.T) {
	s, n := s8aGate(t)
	f := &s8aStarter{ticks: []string{"100"}}
	s.execStart = f.starter()
	if err := n.PrepareUnbound(t.Context(), s8aSandbox(), s8aContainer(), "containerd", time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	want := sandboxpolicy.Binding{Runtime: "containerd", ContainerID: s8aID, CgroupPath: s8aCgroup, CgroupID: s8aCgroupID, PID: s8aPID, MountNamespace: s8aMountNS, PodUID: "pod-uid", Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular"}
	if len(f.censused) != 1 || !sameStartIdentity(f.censused[0], want) || len(f.bound) != 0 || s.prestart.len() != 0 {
		t.Fatalf("census %+v, bound %v, registry %d", f.censused, f.bound, s.prestart.len())
	}
	f.mu.Lock()
	f.censusErr = errors.New("fence refused")
	f.mu.Unlock()
	if err := n.PrepareUnbound(t.Context(), s8aSandbox(), s8aContainer(), "containerd", time.Now().Add(time.Second)); err == nil || !strings.Contains(err.Error(), "fence refused") {
		t.Fatalf("census error: %v", err)
	}
	f.mu.Lock()
	f.censusErr, f.delay = nil, time.Minute
	f.mu.Unlock()
	start := time.Now()
	if err := n.PrepareUnbound(t.Context(), s8aSandbox(), s8aContainer(), "containerd", start.Add(200*time.Millisecond)); err == nil || !strings.Contains(err.Error(), "work deadline") || time.Since(start) > time.Second {
		t.Fatalf("slow census: %v after %v", err, time.Since(start))
	}
	count := func() int {
		f.mu.Lock()
		defer f.mu.Unlock()
		return len(f.censused)
	}
	// No fence configured: nil at once, even for an unsupported runtime or
	// an unverifiable identity (CodeRabbit #1237 4818645952).
	f.mu.Lock()
	f.noFence = true
	f.mu.Unlock()
	noPID := s8aContainer()
	noPID.Pid = 0
	before := count()
	if err := n.PrepareUnbound(t.Context(), s8aSandbox(), noPID, "cri-o", time.Now().Add(time.Second)); err != nil || count() != before {
		t.Fatalf("no fence: %v, census %d", err, count()-before)
	}
	f.mu.Lock()
	f.noFence = false
	f.mu.Unlock()
	// An identity fault refuses before the census. The slow census may
	// still run: read and write under its lock.
	ctr := s8aContainer()
	ctr.Pid = 0
	censused := count()
	if err := n.PrepareUnbound(t.Context(), s8aSandbox(), ctr, "containerd", time.Now().Add(time.Second)); err == nil || count() != censused {
		t.Fatalf("no PID: %v, census %d", err, count()-censused)
	}
}

// TestS8bBindExecTimingLogged (LOW-P3): the timing evidence is logged for
// every bind outcome: an error, and a bind that does not answer by the
// deadline, once at the deadline and again with its timings when it
// answers late.
func TestS8bBindExecTimingLogged(t *testing.T) {
	var mu sync.Mutex
	var records []map[string]any
	previous := logExecBindTiming
	logExecBindTiming = func(details ...helpers.IDetails) {
		fields := map[string]any{}
		for _, d := range details {
			fields[d.Key()] = d.Value()
		}
		mu.Lock()
		records = append(records, fields)
		mu.Unlock()
	}
	t.Cleanup(func() { logExecBindTiming = previous })
	logged := func() []map[string]any {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(records)
	}

	s, n := s8aGate(t)
	f := &s8aStarter{ticks: []string{"100"}, result: sandboxpolicy.StartingResult{Publish: time.Millisecond}, bindErr: errors.New("exec binding refused")}
	s.execStart = f.starter()
	if _, err := n.BindExec(t.Context(), s8aSandbox(), s8aContainer(), "containerd", sandboxpolicy.PodClassification{}, time.Now().Add(time.Second)); err == nil {
		t.Fatal("the bind error was lost")
	}
	if r := logged(); len(r) != 1 || r[0]["timedOut"] != "false" || r[0]["publish"] != "1ms" || r[0]["error"] == nil {
		t.Fatalf("bind error: logged %v", r)
	}

	s, n = s8aGate(t)
	f = &s8aStarter{ticks: []string{"100"}, result: sandboxpolicy.StartingResult{Confirmed: true, Publish: 2 * time.Millisecond}, delay: 400 * time.Millisecond}
	s.execStart = f.starter()
	if _, err := n.BindExec(t.Context(), s8aSandbox(), s8aContainer(), "containerd", sandboxpolicy.PodClassification{}, time.Now().Add(100*time.Millisecond)); err == nil || !strings.Contains(err.Error(), "work deadline") {
		t.Fatalf("slow bind: %v", err)
	}
	if r := logged(); len(r) != 2 || r[1]["timedOut"] != "true" || r[1]["late"] != "false" {
		t.Fatalf("timeout: logged %v", r)
	}
	for end := time.Now().Add(5 * time.Second); len(logged()) < 3 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	if r := logged(); len(r) != 3 || r[2]["timedOut"] != "true" || r[2]["late"] != "true" || r[2]["publish"] != "2ms" {
		t.Fatalf("late answer: logged %v", r)
	}
}

// TestS8aBindExecRefusals: every identity fault refuses before the bind;
// a bind fault, an unconfirmed bind, a reused PID after the bind, or a bind
// that does not answer by the deadline is unconfirmed.
func TestS8aBindExecRefusals(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*startgate.Sandbox, *nriapi.Container, *string, *s8aStarter)
		bound   bool
		reason  string
		wantErr string
	}{
		{name: "cri-o", mutate: func(_ *startgate.Sandbox, _ *nriapi.Container, rt *string, _ *s8aStarter) { *rt = "cri-o" }, wantErr: "containerd only"},
		{name: "short id", mutate: func(_ *startgate.Sandbox, c *nriapi.Container, _ *string, _ *s8aStarter) { c.Id = "abc" }, wantErr: "full containerd ID"},
		{name: "no pid", mutate: func(_ *startgate.Sandbox, c *nriapi.Container, _ *string, _ *s8aStarter) { c.Pid = 0 }, wantErr: "no init PID"},
		{name: "pod cgroup unresolved", mutate: func(sb *startgate.Sandbox, _ *nriapi.Container, _ *string, _ *s8aStarter) { sb.CgroupID = 0 }, wantErr: "not resolved"},
		{name: "not a child of the pod cgroup", mutate: func(sb *startgate.Sandbox, _ *nriapi.Container, _ *string, _ *s8aStarter) {
			sb.CgroupPath = "/other.slice"
		}, wantErr: "not a child"},
		{name: "pod UID", mutate: func(sb *startgate.Sandbox, _ *nriapi.Container, _ *string, _ *s8aStarter) { sb.UID = "other" }, wantErr: "pod UID"},
		{name: "undeclared container", mutate: func(_ *startgate.Sandbox, c *nriapi.Container, _ *string, _ *s8aStarter) { c.Name = "ghost" }, wantErr: "not in the pod spec"},
		{name: "pid reused while read", mutate: func(_ *startgate.Sandbox, _ *nriapi.Container, _ *string, f *s8aStarter) {
			f.ticks = []string{"100", "200"}
		}, wantErr: "PID reused"},
		{name: "pid reused during the bind", mutate: func(_ *startgate.Sandbox, _ *nriapi.Container, _ *string, f *s8aStarter) {
			f.ticks = []string{"100", "100", "300"}
		}, bound: true, wantErr: "PID reused"},
		{name: "bind error", mutate: func(_ *startgate.Sandbox, _ *nriapi.Container, _ *string, f *s8aStarter) {
			f.result, f.bindErr = sandboxpolicy.StartingResult{Reason: sandboxpolicy.ExecBindingCapacityExhausted}, errors.New("exec binding refused")
		}, bound: true, reason: sandboxpolicy.ExecBindingCapacityExhausted, wantErr: "refused"},
		{name: "unconfirmed", mutate: func(_ *startgate.Sandbox, _ *nriapi.Container, _ *string, f *s8aStarter) {
			f.result = sandboxpolicy.StartingResult{}
		}, bound: true, wantErr: "without a confirmed commit"},
		{name: "deadline", mutate: func(_ *startgate.Sandbox, _ *nriapi.Container, _ *string, f *s8aStarter) { f.delay = time.Minute }, bound: true, wantErr: "work deadline"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, n := s8aGate(t)
			f := &s8aStarter{ticks: []string{"100"}, result: sandboxpolicy.StartingResult{Confirmed: true}}
			sb, ctr, runtime := s8aSandbox(), s8aContainer(), "containerd"
			tc.mutate(&sb, ctr, &runtime, f)
			s.execStart = f.starter()
			start := time.Now()
			res, err := n.BindExec(t.Context(), sb, ctr, runtime, sandboxpolicy.PodClassification{}, start.Add(200*time.Millisecond))
			if err == nil || res.Confirmed || !strings.Contains(err.Error(), tc.wantErr) || res.Reason != tc.reason {
				t.Fatalf("BindExec = %+v, %v; want %q", res, err, tc.wantErr)
			}
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("BindExec took %v past a 200ms deadline", elapsed)
			}
			// The deadline case's bind may still run: read under its lock.
			f.mu.Lock()
			got := len(f.bound) > 0
			f.mu.Unlock()
			if got != tc.bound {
				t.Fatalf("bound %v, want %v", got, tc.bound)
			}
		})
	}
}

// TestS8aBindExecRegistryConflict: a container already registered with
// another identity is refused, and the registry keeps the first one.
func TestS8aBindExecRegistryConflict(t *testing.T) {
	s, n := s8aGate(t)
	f := &s8aStarter{ticks: []string{"100"}, result: sandboxpolicy.StartingResult{Confirmed: true}}
	s.execStart = f.starter()
	old := sandboxpolicy.Binding{Runtime: "containerd", ContainerID: s8aID, PID: 1}
	if err := s.prestart.add(old, "sb0"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.BindExec(t.Context(), s8aSandbox(), s8aContainer(), "containerd", sandboxpolicy.PodClassification{}, time.Now().Add(time.Second)); err == nil || !strings.Contains(err.Error(), "another identity") {
		t.Fatalf("BindExec = %v", err)
	}
	if len(f.bound) != 0 || !s.prestart.matches(old) {
		t.Fatal("the conflicting binding replaced the first or was bound")
	}
}

// TestS8aExecFenceActive: the gate reads the starter's fence state, and
// none without a starter.
func TestS8aExecFenceActive(t *testing.T) {
	s, n := s8aGate(t)
	if n.ExecFenceActive() {
		t.Fatal("active without a starter")
	}
	s.execStart = (&s8aStarter{ticks: []string{"1"}}).starter()
	if n.ExecFenceActive() {
		t.Fatal("active with a dormant fence")
	}
	s.execStart.fenceActive = func() bool { return true }
	if !n.ExecFenceActive() {
		t.Fatal("not active")
	}
}

// TestS8aRegistryLifecycle: add, conflict, sandbox removal, and a view that
// drops only an entry whose cgroup is proven gone.
func TestS8aRegistryLifecycle(t *testing.T) {
	var r prestartRegistry
	a := sandboxpolicy.Binding{Runtime: "containerd", ContainerID: "a", CgroupPath: "/a", CgroupID: 1, PID: 1, PodLabels: map[string]string{"k": "v"}}
	b := sandboxpolicy.Binding{Runtime: "containerd", ContainerID: "b", CgroupPath: "/b", CgroupID: 2, PID: 2}
	c := sandboxpolicy.Binding{Runtime: "containerd", ContainerID: "c", CgroupPath: "/c", CgroupID: 3, PID: 3}
	for _, x := range []struct {
		b  sandboxpolicy.Binding
		sb string
	}{{a, "sb1"}, {b, "sb1"}, {c, "sb2"}} {
		if err := r.add(x.b, x.sb); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.add(a, "sb1"); err != nil {
		t.Fatalf("re-adding the same identity: %v", err)
	}
	moved := a
	moved.CgroupID = 9
	if err := r.add(moved, "sb1"); err == nil {
		t.Fatal("a conflicting identity was accepted")
	}
	v := r.view(cgroupGoneFor(func(path string) (uint64, error) {
		switch path {
		case "/a":
			return 1, nil
		case "/b":
			return 0, fmt.Errorf("open: %w", fs.ErrNotExist)
		}
		return 0, errors.New("permission denied")
	}))
	if len(v.entries) != 2 || r.len() != 2 || r.matches(b) {
		t.Fatalf("view %v, registry %d", v.entries, r.len())
	}
	v.entries["containerd://a"].PodLabels["k"] = "changed"
	if !r.matches(a) || r.entries["containerd://a"].binding.PodLabels["k"] != "v" {
		t.Fatal("the view aliases the registry")
	}
	r.removeSandbox("sb2")
	if r.matches(c) || !r.matches(a) {
		t.Fatal("removeSandbox removed the wrong entries")
	}
	r.remove("containerd://a")
	if r.len() != 0 || r.view(nil) != nil {
		t.Fatal("entries remain")
	}
	// A recreated cgroup at the same path is another container: gone.
	_ = r.add(a, "sb1")
	r.view(cgroupGoneFor(func(string) (uint64, error) { return 7, nil }))
	if r.len() != 0 {
		t.Fatal("a recreated cgroup kept the entry")
	}
}

// s8aSnapshotFixture is a pod whose app container the API does not report
// Running yet, and its prestart binding.
func s8aSnapshotFixture() (*corev1.Pod, *corev1.Namespace, sandboxpolicy.Binding, *containercollection.Container) {
	pod, namespace, containers := bindingFixtures()
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}}}}
	pod.Status.InitContainerStatuses, pod.Status.EphemeralContainerStatuses = nil, nil
	c := containers[0]
	b := sandboxpolicy.Binding{Runtime: "containerd", ContainerID: c.Runtime.ContainerID, CgroupPath: c.CgroupV2, CgroupID: c.CgroupID, PID: c.Runtime.ContainerPID, MountNamespace: c.Mntns,
		PodUID: "pod-uid", Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular", PodLabels: map[string]string{"app": "bound"}}
	return pod, namespace, b, c
}

func selectAll(sandboxpolicy.Binding) bool { return true }

// TestS8aSnapshotCorrelatesPrestart: a registry entry is correlated as a
// Running container: bound with its registry identity when the collection
// lacks it, or when the collection agrees exactly; never pending; with the
// pod's current labels.
func TestS8aSnapshotCorrelatesPrestart(t *testing.T) {
	pod, namespace, b, c := s8aSnapshotFixture()
	for _, collection := range [][]*containercollection.Container{nil, {c}} {
		client := fake.NewSimpleClientset(pod, namespace)
		view := &prestartView{entries: map[string]sandboxpolicy.Binding{prestartKey(b): b}}
		got, err := snapshotBindings(t.Context(), client, collection, "node", selectAll, nil, view)
		if err != nil {
			t.Fatalf("collection %d: %v", len(collection), err)
		}
		if len(got) != 1 || !sameStartIdentity(got[0], b) || got[0].PodLabels["app"] != "current" || got[0].NamespaceLabels["team"] != "red" || len(view.settled) != 0 {
			t.Fatalf("collection %d: bindings %+v, settled %v", len(collection), got, view.settled)
		}
	}
	// Without the registry the same live container is pending.
	client := fake.NewSimpleClientset(pod, namespace)
	if _, err := snapshotBindings(t.Context(), client, []*containercollection.Container{c}, "node", selectAll, nil, nil); !errors.As(err, new(*sandboxpolicy.BindingPendingError)) {
		t.Fatalf("without the registry: %v", err)
	}
	// In the fence census too.
	census, err := snapshotFenceBindingsWith(t.Context(), fake.NewSimpleClientset(pod, namespace), []*containercollection.Container{c}, "node", selectAll, &prestartView{entries: map[string]sandboxpolicy.Binding{prestartKey(b): b}})
	if err != nil || len(census.Members) != 1 {
		t.Fatalf("census %+v, %v", census, err)
	}
	// An unselected entry is not bound (an authorized nonmatch).
	view := &prestartView{entries: map[string]sandboxpolicy.Binding{prestartKey(b): b}}
	got, err := snapshotBindings(t.Context(), fake.NewSimpleClientset(pod, namespace), nil, "node", func(sandboxpolicy.Binding) bool { return false }, nil, view)
	if err != nil || len(got) != 0 {
		t.Fatalf("unselected: %+v, %v", got, err)
	}
}

// TestS8aSnapshotPrestartMismatchIsolated (rev-c MEDIUM-2): a collection
// that contradicts a prestart binding faults only that binding: it stays
// bound at its prestart identity, unsettled, and the snapshot is pending
// (no policy Ready), while a healthy prestart entry and the Running
// containers next to it bind as usual.
func TestS8aSnapshotPrestartMismatchIsolated(t *testing.T) {
	mutations := map[string]func(*containercollection.Container){
		"pid":       func(c *containercollection.Container) { c.Runtime.ContainerPID++ },
		"cgroup":    func(c *containercollection.Container) { c.CgroupID += 50 },
		"path":      func(c *containercollection.Container) { c.CgroupV2 += "x" },
		"mount":     func(c *containercollection.Container) { c.Mntns++ },
		"container": func(c *containercollection.Container) { c.K8s.ContainerName = "other" },
		"pod":       func(c *containercollection.Container) { c.K8s.PodUID = "other" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			pod, namespace, containers := bindingFixtures()
			// app: bound before start and contradicted; debug: bound before
			// start, not discovered yet (healthy); init: Running.
			pod.Status.ContainerStatuses, pod.Status.EphemeralContainerStatuses = nil, nil
			app, initC, debug := containers[0], containers[1], containers[2]
			bad := sandboxpolicy.Binding{Runtime: "containerd", ContainerID: app.Runtime.ContainerID, CgroupPath: app.CgroupV2, CgroupID: app.CgroupID, PID: app.Runtime.ContainerPID, MountNamespace: app.Mntns, PodUID: "pod-uid", Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular"}
			good := sandboxpolicy.Binding{Runtime: "containerd", ContainerID: debug.Runtime.ContainerID, CgroupPath: debug.CgroupV2, CgroupID: debug.CgroupID, PID: debug.Runtime.ContainerPID, MountNamespace: debug.Mntns, PodUID: "pod-uid", Namespace: "ns", PodName: "pod", ContainerName: "debug", Kind: "ephemeral"}
			mutate(app)
			view := &prestartView{entries: map[string]sandboxpolicy.Binding{prestartKey(bad): bad, prestartKey(good): good}}
			got, err := snapshotBindings(t.Context(), fake.NewSimpleClientset(pod, namespace), []*containercollection.Container{app, initC}, "node", selectAll, nil, view)
			var pending *sandboxpolicy.BindingPendingError
			if !errors.As(err, &pending) || len(pending.Mismatched) != 1 || !sameStartIdentity(pending.Mismatched[0], bad) || pending.Containers != 1 {
				t.Fatalf("error %v (%+v)", err, pending)
			}
			if len(got) != 3 {
				t.Fatalf("bindings %+v", got)
			}
			found := map[string]bool{}
			for _, b := range got {
				switch b.ContainerName {
				case "app":
					found["app"] = sameStartIdentity(b, bad)
				case "debug":
					found["debug"] = sameStartIdentity(b, good)
				case "init":
					found["init"] = b.CgroupID == initC.CgroupID
				}
			}
			if !found["app"] || !found["debug"] || !found["init"] {
				t.Fatalf("bindings %+v", got)
			}
			if len(view.settled) != 0 {
				t.Fatalf("settled %v", view.settled)
			}
		})
	}
}

// TestS8aSnapshotSettlesPrestart: once the API reports the container Running
// (or exited) the entry is settled; the API path binds it.
func TestS8aSnapshotSettlesPrestart(t *testing.T) {
	for _, state := range []corev1.ContainerState{{Running: &corev1.ContainerStateRunning{}}, {Terminated: &corev1.ContainerStateTerminated{}}} {
		pod, namespace, b, c := s8aSnapshotFixture()
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", ContainerID: "containerd://" + b.ContainerID, State: state}}
		if state.Terminated != nil {
			pod.Status.ContainerStatuses[0].State.Terminated.ContainerID = "containerd://" + b.ContainerID
		}
		view := &prestartView{entries: map[string]sandboxpolicy.Binding{prestartKey(b): b}}
		got, err := snapshotBindings(t.Context(), fake.NewSimpleClientset(pod, namespace), []*containercollection.Container{c}, "node", selectAll, nil, view)
		if err != nil || len(view.settled) != 1 || view.settled[0] != prestartKey(b) {
			t.Fatalf("state %+v: %+v, %v, settled %v", state, got, err, view.settled)
		}
		if wantBound := state.Running != nil; (len(got) == 1) != wantBound {
			t.Fatalf("state %+v: bindings %+v", state, got)
		}
	}
}

// TestS8aRefreshNeverWithdrawsPrestart: a binding made before start stays
// bound across refreshes while the API has not reported its container
// Running; once the runtime removes it, the next refresh withdraws it.
func TestS8aRefreshNeverWithdrawsPrestart(t *testing.T) {
	s, b := attestedTestService(t)
	pod, namespace, binding, _ := s8aSnapshotFixture()
	if err := s.Controller.InitialSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.prestart.add(binding, "sb1"); err != nil {
		t.Fatal(err)
	}
	res, err := s.Controller.BindStarting(t.Context(), binding, startingClass(t, s.Controller, binding), time.Now().Add(time.Second))
	if err != nil || !res.Confirmed || b.replaces != 1 {
		t.Fatalf("BindStarting = %+v, %v (replaces %d)", res, err, b.replaces)
	}
	client := fake.NewSimpleClientset(pod, namespace)
	refresh := func() {
		_ = s.Controller.Refresh(t.Context(), func(ctx context.Context, selected func(sandboxpolicy.Binding) bool) ([]sandboxpolicy.Binding, error) {
			view := s.prestart.view(nil)
			bindings, err := snapshotBindings(ctx, client, nil, "node", selected, nil, view)
			if view != nil {
				s.prestart.remove(view.settled...)
			}
			return bindings, err
		})
	}
	for range 3 {
		refresh()
	}
	if b.withdraws != 0 {
		t.Fatalf("a refresh withdrew the prestart binding (%d)", b.withdraws)
	}
	s.prestart.remove(prestartKey(binding))
	refresh()
	if b.withdraws != 1 {
		t.Fatalf("withdraws after removal: %d", b.withdraws)
	}
}

// TestS8aSettleRequiresSameIdentity: an entry the API reports Running
// settles only when the collection gives exactly its identity; on a
// mismatch the prestart binding (its key) stays bound, unsettled, and the
// snapshot is pending.
func TestS8aSettleRequiresSameIdentity(t *testing.T) {
	pod, namespace, b, c := s8aSnapshotFixture()
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", ContainerID: "containerd://" + b.ContainerID, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}
	c.Mntns++
	view := &prestartView{entries: map[string]sandboxpolicy.Binding{prestartKey(b): b}}
	got, err := snapshotBindings(t.Context(), fake.NewSimpleClientset(pod, namespace), []*containercollection.Container{c}, "node", selectAll, nil, view)
	var pending *sandboxpolicy.BindingPendingError
	if !errors.As(err, &pending) || len(pending.Mismatched) != 1 || len(view.settled) != 0 {
		t.Fatalf("a Running container with another identity settled: %+v, %v, settled %v", got, err, view.settled)
	}
	if len(got) != 1 || !sameStartIdentity(got[0], b) || got[0].PodLabels["app"] != "current" {
		t.Fatalf("bindings %+v", got)
	}
}

// TestS8aRefreshMismatchDoesNotStall (rev-c MEDIUM-2): with one contradicted
// prestart binding the refresh still applies the rest: the contradicted
// binding is neither withdrawn nor confirmed, and a new healthy one binds.
func TestS8aRefreshMismatchDoesNotStall(t *testing.T) {
	s, b := attestedTestService(t)
	pod, namespace, containers := bindingFixtures()
	pod.Status.ContainerStatuses, pod.Status.InitContainerStatuses, pod.Status.EphemeralContainerStatuses = nil, nil, nil
	app := containers[0]
	bad := sandboxpolicy.Binding{Runtime: "containerd", ContainerID: app.Runtime.ContainerID, CgroupPath: app.CgroupV2, CgroupID: app.CgroupID, PID: app.Runtime.ContainerPID, MountNamespace: app.Mntns, PodUID: "pod-uid", Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular"}
	if err := s.Controller.InitialSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.prestart.add(bad, "sb1"); err != nil {
		t.Fatal(err)
	}
	if res, err := s.Controller.BindStarting(t.Context(), bad, startingClass(t, s.Controller, bad), time.Now().Add(time.Second)); err != nil || !res.Confirmed {
		t.Fatalf("BindStarting = %+v, %v", res, err)
	}
	app.Mntns++ // the collection now contradicts it
	client := fake.NewSimpleClientset(pod, namespace)
	var lastErr error
	refresh := func() {
		lastErr = s.Controller.Refresh(t.Context(), func(ctx context.Context, selected func(sandboxpolicy.Binding) bool) ([]sandboxpolicy.Binding, error) {
			view := s.prestart.view(nil)
			bindings, err := snapshotBindings(ctx, client, []*containercollection.Container{app}, "node", selected, nil, view)
			if view != nil {
				s.prestart.remove(view.settled...)
			}
			return bindings, err
		})
	}
	refresh()
	var pending *sandboxpolicy.BindingPendingError
	if !errors.As(lastErr, &pending) || len(pending.Mismatched) != 1 {
		t.Fatalf("refresh = %v", lastErr)
	}
	if b.withdraws != 0 || !s.prestart.matches(bad) {
		t.Fatalf("withdraws %d, registered %v", b.withdraws, s.prestart.matches(bad))
	}
	// Another container (bound before start, healthy) is bound by the same
	// refreshes: nothing stalls.
	other := sandboxpolicy.Binding{Runtime: "containerd", ContainerID: strings.Repeat("e", 64), CgroupPath: "/kubepods/e", CgroupID: 555, PID: 777, MountNamespace: 888, PodUID: "pod-uid", Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular"}
	if err := s.prestart.add(other, "sb1"); err != nil {
		t.Fatal(err)
	}
	before := b.replaces
	refresh()
	if b.replaces <= before || b.withdraws != 0 {
		t.Fatalf("replaces %d -> %d, withdraws %d: the refresh stalled", before, b.replaces, b.withdraws)
	}
}

// TestS8aBindExecNotSelected: the controller's NotSelected passes through,
// and the container leaves the prestart registry (nothing was bound).
func TestS8aBindExecNotSelected(t *testing.T) {
	s, n := s8aGate(t)
	f := &s8aStarter{ticks: []string{"100"}, result: sandboxpolicy.StartingResult{NotSelected: true}}
	s.execStart = f.starter()
	res, err := n.BindExec(t.Context(), s8aSandbox(), s8aContainer(), "containerd", sandboxpolicy.PodClassification{}, time.Now().Add(time.Second))
	if err != nil || !res.NotSelected || res.Confirmed || s.prestart.len() != 0 {
		t.Fatalf("BindExec = %+v, %v; registry %d", res, err, s.prestart.len())
	}
}

// attestingServiceBackend is serviceTestBackend with a read-only
// attestation that passes (S8b: a bind confirms only after the exec route
// attests; a backend without attestation is refused).
type attestingServiceBackend struct{ *serviceTestBackend }

func (attestingServiceBackend) Attest(context.Context, sandboxpolicy.Binding, string) error {
	return nil
}

// attestedTestService is testService whose controller's backend attests.
func attestedTestService(t *testing.T) (*Service, *serviceTestBackend) {
	t.Helper()
	s, b := testService(t)
	controller, err := sandboxpolicy.NewController(s.options.Dynamic, attestingServiceBackend{b}, nil, nil, sandboxpolicy.Options{Node: api.NodeReference{Name: "node", UID: "node-uid"}, AgentNamespace: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	s.Controller = controller
	s.backend = attestingServiceBackend{b}
	return s, b
}

// TestS8aRunningRegisteredIsolated (CodeRabbit #1236 4816844623): a
// registered container the API reports Running is checked against its
// registered identity before any check that would reject the whole
// snapshot: another pod UID or no mount namespace in discovery keeps the
// registered binding (unconfirmed, unsettled) while the healthy Running
// sibling binds; not discovered yet, it stays bound and registered.
func TestS8aRunningRegisteredIsolated(t *testing.T) {
	mutations := map[string]func(*containercollection.Container){
		"pod uid":         func(c *containercollection.Container) { c.K8s.PodUID = "other" },
		"no mount ns":     func(c *containercollection.Container) { c.Mntns = 0 },
		"container name":  func(c *containercollection.Container) { c.K8s.ContainerName = "other" },
		"not discovered":  nil,
		"agrees (settle)": func(*containercollection.Container) {},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			pod, namespace, containers := bindingFixtures()
			pod.Status.EphemeralContainerStatuses = nil
			app, initC := containers[0], containers[1]
			b := sandboxpolicy.Binding{Runtime: "containerd", ContainerID: app.Runtime.ContainerID, CgroupPath: app.CgroupV2, CgroupID: app.CgroupID, PID: app.Runtime.ContainerPID, MountNamespace: app.Mntns, PodUID: "pod-uid", Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular"}
			listed := []*containercollection.Container{initC}
			if mutate != nil {
				mutate(app)
				listed = append(listed, app)
			}
			view := &prestartView{entries: map[string]sandboxpolicy.Binding{prestartKey(b): b}}
			got, err := snapshotBindings(t.Context(), fake.NewSimpleClientset(pod, namespace), listed, "node", selectAll, nil, view)
			var pending *sandboxpolicy.BindingPendingError
			switch name {
			case "agrees (settle)":
				if err != nil || len(view.settled) != 1 || len(got) != 2 {
					t.Fatalf("%+v, %v, settled %v", got, err, view.settled)
				}
				return
			case "not discovered":
				if err != nil || len(view.settled) != 0 || len(got) != 2 {
					t.Fatalf("%+v, %v, settled %v", got, err, view.settled)
				}
			default:
				if !errors.As(err, &pending) || len(pending.Mismatched) != 1 || len(view.settled) != 0 || len(got) != 2 {
					t.Fatalf("%+v, %v (%+v), settled %v", got, err, pending, view.settled)
				}
			}
			for _, g := range got {
				if g.ContainerName == "app" && !sameStartIdentity(g, b) {
					t.Fatalf("app bound with %+v, want its registered identity", g)
				}
			}
		})
	}
}

// TestS8aExitedRegisteredSettlesOnlyItsOwn (CodeRabbit #1236 4816844626): an
// exit settles a registered container only when the API reports it for that
// pod and container and discovery does not contradict its identity; otherwise
// the registered binding is kept (unconfirmed, unsettled).
func TestS8aExitedRegisteredSettlesOnlyItsOwn(t *testing.T) {
	cases := map[string]struct {
		owner  string // container whose status reports the exit
		mutate func(*containercollection.Container)
		listed bool
		settle bool
	}{
		"own exit, not discovered":    {owner: "app", settle: true},
		"own exit, discovery agrees":  {owner: "app", listed: true, mutate: func(*containercollection.Container) {}, settle: true},
		"own exit, discovery differs": {owner: "app", listed: true, mutate: func(c *containercollection.Container) { c.Mntns++ }},
		"exit of another container":   {owner: "init"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			pod, namespace, b, c := s8aSnapshotFixture()
			term := corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ContainerID: "containerd://" + b.ContainerID}}
			if tc.owner == "app" {
				pod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", State: term}}
			} else {
				pod.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: "init", State: term}}
			}
			var listed []*containercollection.Container
			if tc.listed {
				tc.mutate(c)
				listed = append(listed, c)
			}
			view := &prestartView{entries: map[string]sandboxpolicy.Binding{prestartKey(b): b}}
			got, err := snapshotBindings(t.Context(), fake.NewSimpleClientset(pod, namespace), listed, "node", selectAll, nil, view)
			if tc.settle {
				if err != nil || len(view.settled) != 1 || len(got) != 0 {
					t.Fatalf("%+v, %v, settled %v", got, err, view.settled)
				}
				return
			}
			var pending *sandboxpolicy.BindingPendingError
			if !errors.As(err, &pending) || len(pending.Mismatched) != 1 || len(view.settled) != 0 || len(got) != 1 || !sameStartIdentity(got[0], b) {
				t.Fatalf("%+v, %v, settled %v", got, err, view.settled)
			}
		})
	}
}

// TestS8aVerdictsResolveThroughRegistry (CodeRabbit #1236 4816844629): before
// a refresh indexes a container bound at start, its verdicts resolve through
// the registry, with the identity check.
func TestS8aVerdictsResolveThroughRegistry(t *testing.T) {
	s, _ := testService(t)
	_, _, b, _ := s8aSnapshotFixture()
	if err := s.prestart.add(b, "sb1"); err != nil {
		t.Fatal(err)
	}
	v := sandboxpolicy.Verdict{ContainerID: b.ContainerID, CgroupID: b.CgroupID, PodUID: b.PodUID, BindingPID: b.PID, MountNamespace: b.MountNamespace}
	if got, ok := s.resolveBinding(v); !ok || !sameStartIdentity(got, b) {
		t.Fatalf("resolveBinding = %+v, %v", got, ok)
	}
	v.BindingPID++
	if _, ok := s.resolveBinding(v); ok {
		t.Fatal("another PID resolved")
	}
	if got, ok := s.resolveCgroup(b.CgroupID); !ok || got.ContainerName != "app" {
		t.Fatalf("resolveCgroup = %+v, %v", got, ok)
	}
	if _, ok := s.resolveCgroup(b.CgroupID + 1000); ok {
		t.Fatal("another cgroup resolved")
	}
}

// startingClass is a Strict classification of b's pod made now: the
// controller's configuration digest (its classification snapshot) and b's
// labels (the test policy is enforce).
func startingClass(t *testing.T, c *sandboxpolicy.Controller, b sandboxpolicy.Binding) sandboxpolicy.PodClassification {
	t.Helper()
	digest := c.ClassifyPod(t.Context(), sandboxpolicy.ClassifyRequest{}, sandboxpolicy.PodSource{Lookup: func(string, string) (sandboxpolicy.PodFacts, bool) { return sandboxpolicy.PodFacts{}, false }}).ConfigDigest
	return sandboxpolicy.PodClassification{Class: sandboxpolicy.PodSelected, Strict: true, Exec: true, ConfigDigest: digest, LabelsDigest: sandboxpolicy.LabelsDigest(b.PodLabels, b.NamespaceLabels)}
}

// TestS8aRunningForAnotherPodKeepsRegistration (CodeRabbit #1236 4817100381,
// 4817100389): when another pod reports a registered runtime ID Running,
// selected or not, the registration is kept (Mismatched, unsettled) with its
// own registered labels, never the other pod's.
func TestS8aRunningForAnotherPodKeepsRegistration(t *testing.T) {
	for _, otherSelected := range []bool{true, false} {
		pod, namespace, b, c := s8aSnapshotFixture()
		other := pod.DeepCopy()
		other.Name, other.UID, other.Labels = "other", "other-uid", map[string]string{"app": "other"}
		other.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", ContainerID: "containerd://" + b.ContainerID, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}
		selector := func(x sandboxpolicy.Binding) bool { return x.PodName != "other" || otherSelected }
		view := &prestartView{entries: map[string]sandboxpolicy.Binding{prestartKey(b): b}}
		got, err := snapshotBindings(t.Context(), fake.NewSimpleClientset(pod, other, namespace), []*containercollection.Container{c}, "node", selector, nil, view)
		var pending *sandboxpolicy.BindingPendingError
		if !errors.As(err, &pending) || len(pending.Mismatched) != 1 || len(view.settled) != 0 {
			t.Fatalf("other selected %v: %+v, %v, settled %v", otherSelected, got, err, view.settled)
		}
		if len(got) != 1 || !sameStartIdentity(got[0], b) || got[0].PodLabels["app"] != "bound" {
			t.Fatalf("other selected %v: bindings %+v", otherSelected, got)
		}
	}
}
