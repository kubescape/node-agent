//go:build linux

package integration

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"k8s.io/apimachinery/pkg/types"
)

// holdValidator fails Acquire for the listed containers and counts the
// leases it hands out and their closes.
type holdValidator struct {
	fail map[string]error
	// stale: the lease of these containers fails its Check.
	stale            map[string]error
	acquired, closed int
}

type holdLease struct {
	v     *holdValidator
	stale error
}

func (l holdLease) Check() error { return l.stale }
func (l holdLease) Close() error { l.v.closed++; return nil }

func (v *holdValidator) Acquire(_ context.Context, b sandboxpolicy.Binding) (igbackend.Lease, error) {
	if err := v.fail[b.ContainerID]; err != nil {
		return nil, err
	}
	v.acquired++
	return holdLease{v, v.stale[b.ContainerID]}, nil
}

// holdKernel has no pod rows and records, at each publication, how many
// leases were already closed.
type holdKernel struct {
	*runtimeFenceFake
	v               *holdValidator
	closedAtPublish []int
	// uids and rows: the pod UID hash and members of each publication.
	uids []uint64
	rows [][]rf.PodMember
	// readState: ReadPod returns the embedded fake's row.
	readState bool
	// publishErr: PublishCensus of the pod with this UID hash fails (a full
	// fence_cgroups map or child cap).
	publishErr map[uint64]error
}

func (k *holdKernel) ReadPod(id uint64) (rf.PodState, bool, error) {
	if k.readState {
		return k.runtimeFenceFake.ReadPod(id)
	}
	return rf.PodState{}, false, nil
}
func (k *holdKernel) PublishCensus(pod *os.File, uid, revision uint64, mode rf.Mode, members []rf.PodMember) (rf.PodRef, error) {
	k.closedAtPublish = append(k.closedAtPublish, k.v.closed)
	k.uids, k.rows = append(k.uids, uid), append(k.rows, members)
	if err := k.publishErr[uid]; err != nil {
		return rf.PodRef{}, err
	}
	return k.runtimeFenceFake.PublishCensus(pod, uid, revision, mode, members)
}

// holdTestManager opens fence cgroups through the real kubelet layout check,
// with one pod cgroup ID per pod cgroup UID (the kubelet's for a mirror pod).
func holdTestManager() (*ExecFenceManager, *holdKernel, *holdValidator) {
	m, f, _ := testFenceManager()
	v := &holdValidator{fail: map[string]error{}}
	k := &holdKernel{runtimeFenceFake: f, v: v}
	m.kernel, m.validator = k, v
	ids := map[types.UID]uint64{}
	m.open = func(b sandboxpolicy.Binding) (*FenceCgroups, error) {
		if _, _, err := fenceBindingCgroupPaths(b); err != nil {
			return nil, err
		}
		if ids[b.RuntimePodUID()] == 0 {
			ids[b.RuntimePodUID()] = uint64(100 + len(ids))
		}
		return &FenceCgroups{PodID: ids[b.RuntimePodUID()], ContainerID: b.CgroupID}, nil
	}
	return m, k, v
}

func kubeletBinding(uid, cgroupUID, container string, cgroupID uint64) sandboxpolicy.Binding {
	return sandboxpolicy.Binding{PodUID: types.UID(uid), ContainerID: container, ContainerName: container, CgroupID: cgroupID, CgroupPath: "/kubepods/burstable/pod" + cgroupUID + "/" + container}
}

const (
	normalPodUID  = "11111111-1111-4111-8111-111111111111"
	mirrorPodUID  = "22222222-2222-4222-8222-222222222222"
	kubeletUID    = "33333333-3333-4333-8333-333333333333"
	exitingPodUID = "44444444-4444-4444-8444-444444444444"
)

func strictCandidate(b sandboxpolicy.Binding) sandboxpolicy.ExecFenceCandidate {
	return sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: fenceTestPlan(api.ModeEnforce), Known: true, Scope: true, MayStrict: true}
}

// A static/mirror pod without a kubelet UID claim (its cgroup is named after
// the kubelet's UID, not the API UID) is held on its own; the normal Strict
// pod commits and hands over.
// The held pod gets no classification: no publication, handover, Off or
// withdrawal.
func TestExecFencePrepareHoldsMirrorPodOnly(t *testing.T) {
	m, k, v := holdTestManager()
	normal := kubeletBinding(normalPodUID, normalPodUID, "app", 11)
	mirror := kubeletBinding(mirrorPodUID, kubeletUID, "static", 21)
	held, err := m.Prepare(t.Context(), []sandboxpolicy.ExecFenceCandidate{strictCandidate(mirror), strictCandidate(normal)})
	if err != nil {
		t.Fatalf("a mirror pod refused the node's census: %v", err)
	}
	if len(held) != 1 || held[mirror.PodUID] == nil || !strings.Contains(held[mirror.PodUID].Error(), "kubelet pod ancestor") {
		t.Fatalf("held %v, want only the mirror pod", held)
	}
	if k.publishes != 1 || len(k.members) != 1 || k.members[0].Mode != rf.Strict {
		t.Fatalf("normal pod census not published: publishes %d members %+v", k.publishes, k.members)
	}
	if err := m.BeforeReplace(t.Context(), normal, "r"); err != nil {
		t.Fatal(err)
	}
	m.SetAttester(fenceTestAttester{generation: 7})
	if err := m.VerifyAndMove(t.Context(), normal, "r"); err != nil || len(k.moved) != 1 {
		t.Fatalf("normal pod not handed over: %v %v", err, k.moved)
	}
	if err := m.BeforeReplace(t.Context(), mirror, "r"); err == nil {
		t.Fatal("held pod may publish")
	}
	if _, err := m.PrepareWithdrawal(t.Context(), mirror); err == nil {
		t.Fatal("held pod may be withdrawn")
	}
	if err := m.Withdrawn(t.Context(), mirror); err == nil {
		t.Fatal("held pod may go Off")
	}
	if v.closed != v.acquired {
		t.Fatalf("leases closed %d of %d", v.closed, v.acquired)
	}
}

// A container that exited between the snapshot and Prepare holds its pod
// (also its sibling that was acquired before it), never the node.
func TestExecFencePrepareVanishedContainerHoldsOnlyItsPod(t *testing.T) {
	m, k, v := holdTestManager()
	normal := kubeletBinding(normalPodUID, normalPodUID, "app", 11)
	sibling := kubeletBinding(exitingPodUID, exitingPodUID, "sidecar", 31)
	gone := kubeletBinding(exitingPodUID, exitingPodUID, "exited", 32)
	v.fail[gone.ContainerID] = errors.New("no such process")
	held, err := m.Prepare(t.Context(), []sandboxpolicy.ExecFenceCandidate{strictCandidate(normal), strictCandidate(sibling), strictCandidate(gone)})
	if err != nil {
		t.Fatalf("an exited container refused the node's census: %v", err)
	}
	if len(held) != 1 || held[gone.PodUID] == nil {
		t.Fatalf("held %v, want only the exiting pod", held)
	}
	if k.publishes != 1 {
		t.Fatalf("publishes %d, want the normal pod only", k.publishes)
	}
	for _, b := range []sandboxpolicy.Binding{sibling, gone} {
		if err := m.BeforeReplace(t.Context(), b, "r"); err == nil {
			t.Fatalf("%s of a held pod may publish", b.ContainerID)
		}
	}
	if err := m.BeforeReplace(t.Context(), normal, "r"); err != nil {
		t.Fatal(err)
	}
	if v.closed != v.acquired || v.acquired != 2 {
		t.Fatalf("leases closed %d of %d", v.closed, v.acquired)
	}
}

// A held pod never gets Off: its authoritatively unselected container is not
// recorded unmarked, and its rows are not touched.
func TestExecFenceHeldPodNeverOff(t *testing.T) {
	m, k, _ := holdTestManager()
	off := kubeletBinding(normalPodUID, normalPodUID, "off", 11)
	broken := kubeletBinding(normalPodUID, kubeletUID, "broken", 12)
	held, err := m.Prepare(t.Context(), []sandboxpolicy.ExecFenceCandidate{
		{Binding: off, Plan: fenceTestPlan(api.ModeEnforce), Known: true, NoExec: true},
		{Binding: broken, Plan: fenceTestPlan(api.ModeEnforce), Known: true, NoExec: true},
	})
	if err != nil || held[off.PodUID] == nil {
		t.Fatalf("held %v err %v, want the pod held", held, err)
	}
	if err := m.BeforeReplace(t.Context(), off, "r"); err == nil {
		t.Fatal("held pod's container treated as authoritative Off")
	}
	if _, err := m.PrepareWithdrawal(t.Context(), off); err == nil {
		t.Fatal("held pod's container may be withdrawn")
	}
	if err := m.Refence(t.Context(), off); err == nil {
		t.Fatal("held pod's container treated as provably unmarked")
	}
	if k.publishes != 0 || len(k.sealed) != 0 {
		t.Fatalf("held pod rows touched: publishes %d sealed %v", k.publishes, k.sealed)
	}
}

// Each pod's leases and cgroup descriptors are released once its census is
// published, not when Prepare returns.
func TestExecFencePrepareReleasesEachPod(t *testing.T) {
	m, k, v := holdTestManager()
	a := kubeletBinding(normalPodUID, normalPodUID, "app", 11)
	b := kubeletBinding(exitingPodUID, exitingPodUID, "web", 31)
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strictCandidate(a), strictCandidate(b)}); err != nil {
		t.Fatal(err)
	}
	if len(k.closedAtPublish) != 2 || k.closedAtPublish[0] != 0 || k.closedAtPublish[1] != 1 || v.closed != 2 {
		t.Fatalf("closed leases at each publication %v (total %d)", k.closedAtPublish, v.closed)
	}
}

// A historical Strict fallback is never weakened by an Audit-only census.
func TestExecFenceKeepsHistoricalStrictFallback(t *testing.T) {
	m, f, b := testFenceManager()
	f.state = rf.PodState{PodRef: rf.PodRef{ID: 10, UIDHash: fenceHash("pod"), Revision: 2}, Fallback: rf.Strict}
	c := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: fenceTestPlan(api.ModeAudit), Known: true, Scope: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{c}); err != nil {
		t.Fatal(err)
	}
	if f.state.Fallback != rf.Strict || f.members[0].Mode != rf.Audit {
		t.Fatalf("published fallback %v members %+v, want Strict fallback", f.state.Fallback, f.members)
	}
}

// An unscoped pod is unmarked only with an authoritative Off for every
// container: an unknown or a marked classification holds the pod.
func TestExecFenceUnscopedPodNeedsAuthoritativeOff(t *testing.T) {
	for _, tc := range []struct {
		name      string
		candidate sandboxpolicy.ExecFenceCandidate
	}{
		{"unknown", sandboxpolicy.ExecFenceCandidate{Plan: fenceTestPlan(api.ModeEnforce)}},
		{"marked", sandboxpolicy.ExecFenceCandidate{Plan: fenceTestPlan(api.ModeEnforce), Known: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, f, b := testFenceManager()
			tc.candidate.Binding = b
			held, err := m.Prepare(t.Context(), []sandboxpolicy.ExecFenceCandidate{tc.candidate})
			if err != nil || held[b.PodUID] == nil || !strings.Contains(held[b.PodUID].Error(), "authoritative Off") {
				t.Fatalf("held %v err %v, want the pod held", held, err)
			}
			if err := m.BeforeReplace(t.Context(), b, "r"); err == nil {
				t.Fatal("unproven container treated as unmarked")
			}
			if f.publishes != 0 {
				t.Fatal("held pod published")
			}
		})
	}
}

// Arming is attested only when the live incarnation is cleared afterwards.
func TestExecFenceArmRequiresClearedLiveIncarnation(t *testing.T) {
	m, f, _ := testFenceManager()
	f.armKeepsLive = true
	if armed, err := m.ArmAndVerify(); err == nil || armed {
		t.Fatalf("arm attested with a live incarnation: %v %v", armed, err)
	}
}

// A lease that no longer checks (the process identity changed) or a row of
// another pod UID at the pod cgroup holds that pod; the other pod commits.
func TestExecFencePrepareHoldsStaleIdentity(t *testing.T) {
	m, k, v := holdTestManager()
	normal := kubeletBinding(normalPodUID, normalPodUID, "app", 11)
	changed := kubeletBinding(exitingPodUID, exitingPodUID, "web", 31)
	v.stale = map[string]error{changed.ContainerID: errors.New("process identity changed")}
	held, err := m.Prepare(t.Context(), []sandboxpolicy.ExecFenceCandidate{strictCandidate(normal), strictCandidate(changed)})
	if err != nil || len(held) != 1 || held[changed.PodUID] == nil {
		t.Fatalf("held %v err %v, want the changed pod held", held, err)
	}
	if k.publishes != 1 {
		t.Fatalf("publishes %d, want the normal pod only", k.publishes)
	}

	m2, f, b := testFenceManager()
	f.state = rf.PodState{PodRef: rf.PodRef{ID: 10, UIDHash: fenceHash("another pod"), Revision: 2}, Fallback: rf.Strict}
	held, err = m2.Prepare(t.Context(), []sandboxpolicy.ExecFenceCandidate{strictCandidate(b)})
	if err != nil || !errors.Is(held[b.PodUID], rf.ErrStalePod) || f.publishes != 0 {
		t.Fatalf("held %v err %v publishes %d, want a stale-pod hold", held, err, f.publishes)
	}
}

// An unknown classification of a classified child republishes its last-good
// class; it is never omitted as if new, nor invented.
func TestExecFenceUnknownKeepsLastGoodClass(t *testing.T) {
	m, f, b := testFenceManager()
	f.state = rf.PodState{PodRef: rf.PodRef{ID: 10, UIDHash: fenceHash("pod"), Revision: 2}, Fallback: rf.Strict, Children: []rf.ChildState{{ChildRef: rf.ChildRef{ID: 11, Identity: fenceBindingID(b)}, Mode: rf.Strict, Owner: 1, Generation: 5}}}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{{Binding: b, Plan: fenceTestPlan(api.ModeAudit), Scope: true, MayStrict: true}}); err != nil {
		t.Fatal(err)
	}
	if len(f.members) != 1 || f.members[0].Mode != rf.Strict {
		t.Fatalf("members %+v, want the last-good Strict class", f.members)
	}
	if err := m.BeforeReplace(t.Context(), b, "r"); err == nil {
		t.Fatal("unknown classification may publish")
	}
}

// A child whose current classification is not Off is never withdrawn.
func TestExecFenceWithdrawalNeedsOffClassification(t *testing.T) {
	m, f, b := testFenceManager()
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strictCandidate(b)}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.PrepareWithdrawal(t.Context(), b); err == nil {
		t.Fatal("Strict child sealed for withdrawal")
	}
	if err := m.Withdrawn(t.Context(), b); err == nil {
		t.Fatal("Strict child published Off")
	}
	if len(f.sealed) != 0 {
		t.Fatalf("sealed %v", f.sealed)
	}
}

// A pod whose census publication fails (IG's fence_cgroups map or its child
// cap is full) is held on its own, with the cause, so the controller reports
// it unconfirmed; it gets no classification (no handover). The other pod
// commits.
func TestExecFencePrepareHoldsPodWhoseCensusPublicationFails(t *testing.T) {
	m, k, v := holdTestManager()
	full := errors.New("fence_cgroups: no space left on device")
	k.publishErr = map[uint64]error{fenceHash(exitingPodUID): full}
	normal := kubeletBinding(normalPodUID, normalPodUID, "app", 11)
	unmarked := kubeletBinding(exitingPodUID, exitingPodUID, "new", 41)
	held, err := m.Prepare(t.Context(), []sandboxpolicy.ExecFenceCandidate{strictCandidate(unmarked), strictCandidate(normal)})
	if err != nil {
		t.Fatalf("one pod's failed publication refused the node's census: %v", err)
	}
	if len(held) != 1 || !errors.Is(held[unmarked.PodUID], full) {
		t.Fatalf("held %v, want only the pod whose publication failed, with the cause", held)
	}
	if err := m.BeforeReplace(t.Context(), unmarked, "r"); err == nil {
		t.Fatal("a pod without a committed census may publish exec")
	}
	if err := m.BeforeReplace(t.Context(), normal, "r"); err != nil {
		t.Fatalf("normal pod held: %v", err)
	}
	if v.closed != v.acquired {
		t.Fatalf("leases closed %d of %d", v.closed, v.acquired)
	}
}

// Native-only custody of a held pod (pod 0) with a committed Audit route:
// there is no fence child of this agent, so a refence strips nothing and
// an ordinary Audit edit is not refused as a refence over an Audit route
// (R1 guards a Strict child's handover, which this binding has none of).
func TestExecFenceHeldPodAuditCustodyRefences(t *testing.T) {
	m, k, _ := holdTestManager()
	b := kubeletBinding(exitingPodUID, exitingPodUID, "new", 41)
	k.publishErr = map[uint64]error{fenceHash(exitingPodUID): errors.New("full")}
	audit := strictCandidate(b)
	audit.Plan = revisionPlan(api.ModeAudit, "r")
	audit.MayStrict = false
	if held, err := m.Prepare(t.Context(), []sandboxpolicy.ExecFenceCandidate{audit}); err != nil || held[b.PodUID] == nil {
		t.Fatalf("pod not held: %v %v", held, err)
	}
	if _, err := m.RetainNativeBinding(t.Context(), b, "r"); err != nil {
		t.Fatal(err)
	}
	m.NativeCommitted(b, true)
	if err := m.Refence(t.Context(), b); err != nil || len(k.sealed) != 0 {
		t.Fatalf("refence of native-only Audit custody: %v refenced %v", err, k.sealed)
	}
	if err := m.BeforeNativeUpdate(t.Context(), b); err != nil || len(k.sealed) != 0 {
		t.Fatalf("native update of native-only Audit custody: %v refenced %v", err, k.sealed)
	}
}

// A pod whose census stays held (a static pod whose proof fails, a cgroup
// layout outside kubepods, a full fence table) may still take native custody
// of its exact exec plan, so its product route is published as without the
// fence. The custody is native-only: BeforeReplace and VerifyAndMove still
// refuse (no handover), and a native change or teardown refences nothing.
// Another revision, or a binding of no held pod, is still refused. A
// committed census of the pod then gives the receipt its exact child.
func TestExecFenceHeldPodTakesNativeOnlyCustody(t *testing.T) {
	outside := kubeletBinding(normalPodUID, normalPodUID, "app", 11)
	outside.CgroupPath = "/system.slice/containerd-app.scope"
	for _, tc := range []struct {
		name string
		b    sandboxpolicy.Binding
		full bool
	}{
		{"static pod proof fails", kubeletBinding(mirrorPodUID, kubeletUID, "static", 21), false},
		{"layout outside kubepods", outside, false},
		{"full fence table", kubeletBinding(exitingPodUID, exitingPodUID, "new", 41), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, k, _ := holdTestManager()
			if tc.full {
				k.publishErr = map[uint64]error{fenceHash(string(tc.b.PodUID)): errors.New("fence_cgroups: no space left on device")}
			}
			held, err := m.Prepare(t.Context(), []sandboxpolicy.ExecFenceCandidate{strictCandidate(tc.b)})
			if err != nil || held[tc.b.PodUID] == nil {
				t.Fatalf("pod not held: %v %v", held, err)
			}
			if _, err := m.RetainNativeBinding(t.Context(), tc.b, "other"); err == nil {
				t.Fatal("custody of another revision")
			}
			if !m.NativeOnly(t.Context(), tc.b) {
				t.Fatal("held binding without custody not native-only")
			}
			release, err := m.RetainNativeBinding(t.Context(), tc.b, "r")
			if err != nil || release == nil {
				t.Fatalf("held pod refused its product route: %v", err)
			}
			if !m.NativeOnly(t.Context(), tc.b) {
				t.Fatal("native-only custody not reported native-only")
			}
			if err := m.BeforeReplace(t.Context(), tc.b, "r"); err == nil {
				t.Fatal("held pod admitted by the fence")
			}
			m.SetAttester(fenceTestAttester{generation: 7})
			if err := m.VerifyAndMove(t.Context(), tc.b, "r"); err == nil || len(k.moved) != 0 {
				t.Fatalf("held pod handed over: %v moved %v", err, k.moved)
			}
			if err := m.BeforeNativeChange(t.Context(), tc.b); err != nil || len(k.sealed) != 0 {
				t.Fatalf("native change of a native-only route: %v refenced %v", err, k.sealed)
			}
			if _, err := m.PrepareWithdrawal(t.Context(), tc.b); err == nil {
				t.Fatal("held pod may go Off")
			}
			release()
			other := kubeletBinding(normalPodUID, normalPodUID, "other", 51)
			if _, err := m.RetainNativeBinding(t.Context(), other, "r"); err == nil {
				t.Fatal("custody of a binding outside the census")
			}
		})
	}
	// The census of the pod commits after native-only custody: the receipt
	// is the exact child, which a native change refences.
	m, k, _ := holdTestManager()
	b := kubeletBinding(exitingPodUID, exitingPodUID, "new", 41)
	k.publishErr = map[uint64]error{fenceHash(exitingPodUID): errors.New("full")}
	if held, err := m.Prepare(t.Context(), []sandboxpolicy.ExecFenceCandidate{strictCandidate(b)}); err != nil || held[b.PodUID] == nil {
		t.Fatalf("pod not held: %v %v", held, err)
	}
	if _, err := m.RetainNativeBinding(t.Context(), b, "r"); err != nil {
		t.Fatal(err)
	}
	// IG commits the Strict route: the commit gives the custody its class
	// (it had none while the census was held).
	m.NativeCommitted(b, false)
	k.publishErr = nil
	if held, err := m.Prepare(t.Context(), []sandboxpolicy.ExecFenceCandidate{strictCandidate(b)}); err != nil || len(held) != 0 {
		t.Fatalf("census not committed: %v %v", held, err)
	}
	if got := *m.native[fenceBindingID(b)]; got.pod == 0 || got.child.ID != b.CgroupID || got.class != rf.Strict {
		t.Fatalf("receipt after the committed census: %+v, want its child and class Strict", got)
	}
	// With the weaken capability, that custody can switch Strict to Audit
	// (before, class 0 left it "switching ... retried" for good).
	if m.classWeaker() != nil && !m.classSwitchable(fenceBindingID(b)) {
		t.Fatal("custody from a held census cannot switch")
	}
	// Held again: the custody names its child, so it is not native-only.
	k.publishErr = map[uint64]error{fenceHash(exitingPodUID): errors.New("full")}
	if held, err := m.Prepare(t.Context(), []sandboxpolicy.ExecFenceCandidate{strictCandidate(b)}); err != nil || held[b.PodUID] == nil {
		t.Fatalf("pod not held again: %v %v", held, err)
	}
	if m.NativeOnly(t.Context(), b) {
		t.Fatal("custody that names a child reported native-only")
	}
	k.publishErr = nil
	if held, err := m.Prepare(t.Context(), []sandboxpolicy.ExecFenceCandidate{strictCandidate(b)}); err != nil || len(held) != 0 {
		t.Fatalf("census not committed: %v %v", held, err)
	}
	k.readState = true
	if err := m.BeforeNativeChange(t.Context(), b); err != nil || len(k.sealed) != 1 {
		t.Fatalf("committed child not refenced before a native change: %v %v", err, k.sealed)
	}
}
