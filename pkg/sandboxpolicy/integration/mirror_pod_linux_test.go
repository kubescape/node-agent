//go:build linux

package integration

import (
	"strings"
	"testing"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"k8s.io/apimachinery/pkg/types"
)

// The cgroup proof of a mirror pod: its kubelet UID must be well-formed as
// the kubelet writes it (an md5 config hash, or a canonical UUID from the
// manifest), and the container's cgroup must have a kubelet pod ancestor of
// exactly that UID, under the same layout and QoS rules as a normal pod. The
// API UID is then not required in the path, and never accepted instead.
func TestFenceBindingCgroupPathsMirror(t *testing.T) {
	const uuidKubelet = "6a6a6a6a-6666-4666-8666-66666666666a"
	for _, tc := range []struct {
		name, kubelet, path, pod string
	}{
		{"cgroupfs burstable", mirrorKubeletUID, "/kubepods/burstable/pod" + mirrorKubeletUID + "/c", "/kubepods/burstable/pod" + mirrorKubeletUID},
		{"cgroupfs guaranteed", mirrorKubeletUID, "/kubepods/pod" + mirrorKubeletUID + "/c", "/kubepods/pod" + mirrorKubeletUID},
		{"systemd besteffort", mirrorKubeletUID, "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod" + mirrorKubeletUID + ".slice/cri-containerd-c.scope", "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod" + mirrorKubeletUID + ".slice"},
		{"manifest UUID systemd", uuidKubelet, "/kubepods.slice/kubepods-pod" + strings.ReplaceAll(uuidKubelet, "-", "_") + ".slice/c", "/kubepods.slice/kubepods-pod" + strings.ReplaceAll(uuidKubelet, "-", "_") + ".slice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := sandboxpolicy.Binding{PodUID: mirrorAPIUID, KubeletPodUID: types.UID(tc.kubelet), CgroupPath: tc.path}
			pod, _, err := fenceBindingCgroupPaths(b)
			if err != nil || pod != tc.pod {
				t.Fatalf("mirror pod cgroup %q, %v; want %q", pod, err, tc.pod)
			}
		})
	}
	for _, tc := range []struct{ name, kubelet, path string }{
		{"annotation mismatch", "fedcba9876543210fedcba9876543210", "/kubepods/burstable/pod" + mirrorKubeletUID + "/c"},
		{"uppercase hash", strings.ToUpper(mirrorKubeletUID), "/kubepods/burstable/pod" + strings.ToUpper(mirrorKubeletUID) + "/c"},
		{"short hash", mirrorKubeletUID[:31], "/kubepods/burstable/pod" + mirrorKubeletUID[:31] + "/c"},
		{"not a hash", "static-web", "/kubepods/burstable/podstatic-web/c"},
		{"uppercase UUID", strings.ToUpper(uuidKubelet), "/kubepods/burstable/pod" + strings.ToUpper(uuidKubelet) + "/c"},
		{"path separator", mirrorKubeletUID + "/x", "/kubepods/burstable/pod" + mirrorKubeletUID + "/x/c"},
		{"normal pod path (API UID)", mirrorKubeletUID, "/kubepods/burstable/pod" + mirrorAPIUID + "/c"},
		{"another pod's cgroup", normalPodUID, "/kubepods/burstable/pod" + mirrorKubeletUID + "/c"},
		{"no QoS parent", mirrorKubeletUID, "/other/pod" + mirrorKubeletUID + "/c"},
		{"pod cgroup itself", mirrorKubeletUID, "/kubepods/burstable/pod" + mirrorKubeletUID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := sandboxpolicy.Binding{PodUID: mirrorAPIUID, KubeletPodUID: types.UID(tc.kubelet), CgroupPath: tc.path}
			if pod, child, err := fenceBindingCgroupPaths(b); err == nil {
				t.Fatalf("accepted %q / %q", pod, child)
			}
		})
	}
	// A normal pod is unchanged: its API UID, canonical, in the path.
	if pod, _, err := fenceBindingCgroupPaths(sandboxpolicy.Binding{PodUID: normalPodUID, CgroupPath: "/kubepods/burstable/pod" + normalPodUID + "/c"}); err != nil || pod != "/kubepods/burstable/pod"+normalPodUID {
		t.Fatalf("normal pod: %q %v", pod, err)
	}
	if _, _, err := fenceBindingCgroupPaths(sandboxpolicy.Binding{PodUID: mirrorKubeletUID, CgroupPath: "/kubepods/burstable/pod" + mirrorKubeletUID + "/c"}); err == nil {
		t.Fatal("a non-UUID API UID accepted without a mirror claim")
	}
}

// A mirror pod with a proven kubelet UID is classified, published, handed
// over and withdrawn like a normal pod. Its row is keyed on the kubelet UID
// (the identity of the pod cgroup); its hold key stays the API UID.
func TestExecFenceMirrorPodWithProofIsFenced(t *testing.T) {
	m, k, v := holdTestManager()
	normal := kubeletBinding(normalPodUID, normalPodUID, "app", 11)
	mirror := kubeletBinding(mirrorAPIUID, mirrorKubeletUID, "static", 21)
	mirror.KubeletPodUID = mirrorKubeletUID
	held, err := m.Prepare(t.Context(), []sandboxpolicy.ExecFenceCandidate{strictCandidate(mirror), strictCandidate(normal)})
	if err != nil || len(held) != 0 {
		t.Fatalf("held %v err %v, want both pods committed", held, err)
	}
	if k.publishes != 2 {
		t.Fatalf("publishes %d, want both pods", k.publishes)
	}
	var mirrorRow *rf.PodMember
	for i, uid := range k.uids {
		if uid == fenceHash(mirrorKubeletUID) {
			mirrorRow = &k.rows[i][0]
		}
		if uid == fenceHash(mirrorAPIUID) {
			t.Fatal("mirror pod row keyed on the API UID")
		}
	}
	if mirrorRow == nil || mirrorRow.Mode != rf.Strict || mirrorRow.Identity != fenceBindingID(mirror) {
		t.Fatalf("mirror row %+v (uids %v)", mirrorRow, k.uids)
	}
	if err := m.BeforeReplace(t.Context(), mirror, "r"); err != nil {
		t.Fatal(err)
	}
	m.SetAttester(fenceTestAttester{generation: 7})
	if err := m.VerifyAndMove(t.Context(), mirror, "r"); err != nil || len(k.moved) != 1 || k.moved[0].Identity != fenceBindingID(mirror) {
		t.Fatalf("mirror pod not handed over: %v %v", err, k.moved)
	}
	if v.closed != v.acquired {
		t.Fatalf("leases closed %d of %d", v.closed, v.acquired)
	}
}

// Every failed proof holds the mirror pod on its own (no row, no
// classification, no publication, Off or withdrawal); the normal pod commits.
func TestExecFenceMirrorPodFailedProofHolds(t *testing.T) {
	for _, tc := range []struct{ name, kubelet, cgroupUID string }{
		{"no annotation", "", mirrorKubeletUID},
		{"annotation mismatch", "fedcba9876543210fedcba9876543210", mirrorKubeletUID},
		{"malformed annotation", "Static-Web", "Static-Web"},
		{"annotation on a non-mirror path", mirrorKubeletUID, mirrorAPIUID},
		{"cgroup of a different pod", normalPodUID, mirrorKubeletUID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, k, _ := holdTestManager()
			normal := kubeletBinding(normalPodUID, normalPodUID, "app", 11)
			mirror := kubeletBinding(mirrorAPIUID, tc.cgroupUID, "static", 21)
			mirror.KubeletPodUID = types.UID(tc.kubelet)
			held, err := m.Prepare(t.Context(), []sandboxpolicy.ExecFenceCandidate{strictCandidate(mirror), strictCandidate(normal)})
			if err != nil || len(held) != 1 || held[mirror.PodUID] == nil {
				t.Fatalf("held %v err %v, want only the mirror pod", held, err)
			}
			if k.publishes != 1 || len(k.uids) != 1 || k.uids[0] != fenceHash(normalPodUID) {
				t.Fatalf("publishes %d uids %v, want the normal pod only", k.publishes, k.uids)
			}
			if err := m.BeforeReplace(t.Context(), mirror, "r"); err == nil {
				t.Fatal("held mirror pod may publish")
			}
			if _, err := m.PrepareWithdrawal(t.Context(), mirror); err == nil {
				t.Fatal("held mirror pod may be withdrawn")
			}
			if err := m.Withdrawn(t.Context(), mirror); err == nil {
				t.Fatal("held mirror pod may go Off")
			}
		})
	}
}

// Re-creating the mirror object (a new API UID for the same running static
// pod) keeps the child identity: the next census commits and the new binding
// hands over the same child.
func TestExecFenceMirrorPodRecreatedKeepsIdentity(t *testing.T) {
	m, k, _ := holdTestManager()
	first := kubeletBinding(mirrorAPIUID, mirrorKubeletUID, "static", 21)
	first.KubeletPodUID = mirrorKubeletUID
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strictCandidate(first)}); err != nil {
		t.Fatal(err)
	}
	k.state = rf.PodState{PodRef: k.state.PodRef, Fallback: rf.Strict, Children: []rf.ChildState{{ChildRef: rf.ChildRef{ID: first.CgroupID, Identity: fenceBindingID(first)}, Mode: rf.Strict}}}
	k.readState = true
	recreated := first
	recreated.PodUID = "77777777-7777-4777-8777-777777777777"
	held, err := m.Prepare(t.Context(), []sandboxpolicy.ExecFenceCandidate{strictCandidate(recreated)})
	if err != nil || len(held) != 0 {
		t.Fatalf("held %v err %v, want the re-created mirror pod committed", held, err)
	}
	if fenceBindingID(recreated) != fenceBindingID(first) {
		t.Fatal("re-created mirror pod changed its child identity")
	}
	m.SetAttester(fenceTestAttester{generation: 7})
	if err := m.VerifyAndMove(t.Context(), recreated, "r"); err != nil || len(k.moved) != 1 {
		t.Fatalf("re-created mirror pod not handed over: %v %v", err, k.moved)
	}
}
