package integration

import (
	"context"
	"errors"
	"testing"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// selectCurrentApp is a policy that selects the "app" container of pods
// labelled app=current. mirrorFixtures' API pod carries app=current; IG's
// own metadata for its containers carries the stale app=stale.
func selectCurrentApp(b sandboxpolicy.Binding) bool {
	return b.PodLabels["app"] == "current" && b.ContainerName == "app"
}

// A live container in the kubelet pod cgroup of its runtime pod UID that no
// API pod claims (the static pod's mirror object is absent) is never settled
// by the API, even when IG's possibly stale labels select no policy: the
// snapshot returns its exact runtime identity as unclaimed, so the controller
// can keep an existing binding of exactly that identity. It is not counted as
// pending (it creates no binding and holds no policy back by itself).
func TestSelectedUnclaimedUnselectedContainerIsReportedUnclaimed(t *testing.T) {
	pod, ns, containers := mirrorFixtures(mirrorKubeletUID, mirrorKubeletUID)
	bindings, err := SnapshotSelectedBindingsFromContainers(t.Context(), fake.NewSimpleClientset(pod, ns), containers, "node", selectCurrentApp)
	if err != nil || len(bindings) != 1 || bindings[0].ContainerID != containers[0].Runtime.ContainerID {
		t.Fatalf("mirror present: %+v %v", bindings, err)
	}
	for _, snapshot := range []func() ([]sandboxpolicy.Binding, error){
		func() ([]sandboxpolicy.Binding, error) {
			return SnapshotSelectedBindingsFromContainers(t.Context(), fake.NewSimpleClientset(ns), containers, "node", selectCurrentApp)
		},
		func() ([]sandboxpolicy.Binding, error) {
			census, err := SnapshotSelectedFenceBindingsFromContainers(t.Context(), fake.NewSimpleClientset(ns), containers, "node", selectCurrentApp)
			return census.Members, err
		},
	} {
		bindings, err := snapshot()
		var pending *sandboxpolicy.BindingPendingError
		if !errors.As(err, &pending) || bindings == nil || len(bindings) != 0 {
			t.Fatalf("mirror absent: unclaimed live containers settled: %+v %v", bindings, err)
		}
		if pending.Containers != 0 || len(pending.Live) != 0 || len(pending.Unclaimed) != len(containers) {
			t.Fatalf("unclaimed containers counted, or not all reported: %+v", pending)
		}
		for i, c := range containers {
			if got := pending.Unclaimed[i]; got.Runtime != "containerd" || got.ContainerID != c.Runtime.ContainerID || got.CgroupID != c.CgroupID || got.CgroupPath != c.CgroupV2 || got.PID != c.Runtime.ContainerPID || got.MountNamespace != c.Mntns || got.PodLabels != nil || got.Kind != "" {
				t.Fatalf("unclaimed identity %+v, want the untrusted runtime identity of %s", got, c.Runtime.ContainerID)
			}
		}
	}
	// A force-deleted regular pod: its containers run in the pod cgroup of
	// its API UID, which nothing claims any more.
	regular, ns, containers := bindingFixtures()
	for _, c := range containers {
		c.CgroupV2 = "/kubepods/burstable/pod" + string(regular.UID) + "/" + c.Runtime.ContainerID
	}
	_, err = SnapshotSelectedBindingsFromContainers(t.Context(), fake.NewSimpleClientset(ns), containers, "node", selectCurrentApp)
	var pending *sandboxpolicy.BindingPendingError
	if !errors.As(err, &pending) || pending.Containers != 0 || len(pending.Unclaimed) != len(containers) {
		t.Fatalf("force-deleted pod's live containers settled: %v", err)
	}
	// Not in the pod cgroup of the runtime pod UID: settled, not unclaimed,
	// even when the path contains that UID.
	for _, cgroup := range []string{"/kubepods/burstable/pod" + mirrorAPIUID + "/", "/user.slice/x" + string(regular.UID) + "/"} {
		for _, c := range containers {
			c.CgroupV2 = cgroup + c.Runtime.ContainerID
		}
		if bindings, err := SnapshotSelectedBindingsFromContainers(t.Context(), fake.NewSimpleClientset(ns), containers, "node", selectCurrentApp); err != nil || len(bindings) != 0 {
			t.Fatalf("%s: container outside its pod cgroup not settled: %+v %v", cgroup, bindings, err)
		}
	}
}

// snapshotObservingBackend is a section backend that counts the complete
// snapshots its SectionBackend passes on and the settles.
type snapshotObservingBackend struct {
	serviceTestBackend
	snapshots int
}

func (b *snapshotObservingBackend) SnapshotComplete() { b.snapshots++ }

// unclaimedTestService is testService. With sections, the backend is a
// SectionBackend with testService's backend as exec and an observing network
// section (no policy has a network section: it gets no plan). counts returns
// the settles and the complete snapshots passed on: of the network section
// with sections, of the single backend (no snapshots) otherwise.
func unclaimedTestService(t *testing.T, sections bool) (s *Service, b *serviceTestBackend, counts func() (settles, snapshots int)) {
	t.Helper()
	s, b = testService(t)
	if !sections {
		return s, b, func() (int, int) { return b.settles, 0 }
	}
	observer := &snapshotObservingBackend{}
	backend, err := sandboxpolicy.NewSectionBackend(b, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	backend.WithNetwork(observer, nil)
	controller, err := sandboxpolicy.NewController(s.options.Dynamic, backend, nil, nil, sandboxpolicy.Options{Node: api.NodeReference{Name: "node", UID: "node-uid"}, AgentNamespace: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	s.Controller, s.backend = controller, backend
	return s, b, func() (int, int) { return observer.settles, observer.snapshots }
}

// The reviewer's probe end to end through the service and the controller: a
// static pod's "app" container is bound while its mirror is present; with
// the mirror absent (IG still reports app=stale) the binding is kept, never
// withdrawn, still correlates verdicts, and the policy reports exactly one
// kept container (not the other two unclaimed ones, which hold no binding);
// when the runtime reports the containers gone the binding goes. While any
// unclaimed container is live, restart survival never settles, kept binding
// or not: neither a single backend nor a SectionBackend (whose sections
// settle on their own) is settled or told the snapshot is complete.
func TestServiceUnclaimedStaticPodKeepsBindingUntilExit(t *testing.T) {
	for _, sections := range []bool{false, true} {
		t.Run(map[bool]string{false: "single backend", true: "section backend"}[sections], func(t *testing.T) {
			testServiceUnclaimedStaticPodKeepsBindingUntilExit(t, sections)
		})
	}
}

func testServiceUnclaimedStaticPodKeepsBindingUntilExit(t *testing.T, sections bool) {
	s, b, counts := unclaimedTestService(t, sections)
	policies := s.options.Dynamic.Resource(sandboxpolicy.PolicyGVR).Namespace("ns")
	p, err := policies.Get(t.Context(), "test", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p.Object["spec"].(map[string]any)["selector"] = map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "current"}}}
	if _, err := policies.Update(t.Context(), p, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	pod, ns, containers := mirrorFixtures(mirrorKubeletUID, mirrorKubeletUID)
	objects := []*corev1.Pod{pod}
	s.snapshot = func(ctx context.Context) ([]sandboxpolicy.Binding, error) {
		client := fake.NewSimpleClientset(ns)
		for _, o := range objects {
			if _, err := client.CoreV1().Pods(o.Namespace).Create(ctx, o, metav1.CreateOptions{}); err != nil {
				return nil, err
			}
		}
		return SnapshotSelectedBindingsFromContainers(ctx, client, containers, "node", selectCurrentApp)
	}
	app := containers[0]
	verdict := sandboxpolicy.Verdict{ContainerID: app.Runtime.ContainerID, CgroupID: app.CgroupID, PodUID: mirrorAPIUID, BindingPID: app.Runtime.ContainerPID, MountNamespace: app.Mntns}
	resolved := func() bool {
		_, byID := s.resolveBinding(verdict)
		_, byCgroup := s.resolveCgroup(app.CgroupID)
		return byID && byCgroup
	}
	// settled reports whether the settle and SnapshotComplete counts are
	// exactly want (SnapshotComplete only with a SectionBackend).
	settled := func(want int) bool {
		settles, snapshots := counts()
		return settles == want && (!sections || snapshots == want)
	}
	s.refresh(t.Context())
	if err := s.Controller.LastError(); err != nil || b.replaces != 1 || !resolved() || !settled(1) {
		t.Fatalf("mirror present: %v, %d replaces, resolved %v, settles/snapshots %v", err, b.replaces, resolved(), fmtCounts(counts))
	}
	objects = nil // the mirror object is deleted; the containers keep running
	for refresh := 0; refresh < 3; refresh++ {
		s.refresh(t.Context())
		var pending *sandboxpolicy.BindingPendingError
		if err := s.Controller.LastError(); !errors.As(err, &pending) || pending.Containers != 0 || pending.Kept != 1 {
			t.Fatalf("refresh %d: kept binding not reported as exactly one kept container: %v", refresh, err)
		}
		if b.withdraws != 0 {
			t.Fatalf("refresh %d: binding of a running container withdrawn", refresh)
		}
		if !resolved() {
			t.Fatalf("refresh %d: kept binding dropped from verdict correlation", refresh)
		}
		if !settled(1) {
			t.Fatalf("refresh %d: settled while unclaimed containers are live: settles/snapshots %v", refresh, fmtCounts(counts))
		}
	}
	// The runtime reports "app" gone; its two siblings are still unclaimed:
	// nothing is kept and the policy is Ready, but nothing settles.
	containers = containers[1:]
	s.refresh(t.Context())
	if err := s.Controller.LastError(); err != nil || b.withdraws != 1 || resolved() {
		t.Fatalf("exited container: %v, %d withdrawals, resolved %v", err, b.withdraws, resolved())
	}
	if !settled(1) {
		t.Fatalf("exited container: settled while unclaimed containers are live: settles/snapshots %v", fmtCounts(counts))
	}
	containers = []*containercollection.Container{}
	s.refresh(t.Context())
	if err := s.Controller.LastError(); err != nil || b.withdraws != 1 || !settled(2) {
		t.Fatalf("all containers gone: %v, %d withdrawals, settles/snapshots %v", err, b.withdraws, fmtCounts(counts))
	}
	// From a fresh start, the mirror-less static pod binds nothing, holds no
	// policy back, and holds restart survival back.
	s, b, counts = unclaimedTestService(t, sections)
	_, _, containers = mirrorFixtures(mirrorKubeletUID, mirrorKubeletUID)
	s.snapshot = func(ctx context.Context) ([]sandboxpolicy.Binding, error) {
		return SnapshotSelectedBindingsFromContainers(ctx, fake.NewSimpleClientset(ns), containers, "node", selectCurrentApp)
	}
	for refresh := 0; refresh < 2; refresh++ {
		s.refresh(t.Context())
		if err := s.Controller.LastError(); err != nil || b.replaces != 0 {
			t.Fatalf("fresh start %d: unclaimed unselected containers: %v, %d replaces", refresh, err, b.replaces)
		}
		if !settled(0) {
			t.Fatalf("fresh start %d: settled while unclaimed containers are live: settles/snapshots %v", refresh, fmtCounts(counts))
		}
	}
	containers = []*containercollection.Container{}
	s.refresh(t.Context())
	if err := s.Controller.LastError(); err != nil || !settled(1) {
		t.Fatalf("fresh start, containers gone: %v, settles/snapshots %v", err, fmtCounts(counts))
	}
}

func fmtCounts(counts func() (int, int)) [2]int {
	settles, snapshots := counts()
	return [2]int{settles, snapshots}
}
