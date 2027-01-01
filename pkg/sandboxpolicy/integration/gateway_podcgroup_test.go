package integration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/host"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const podCgroupTestUID = types.UID("0b6c1f4e-6a1d-4c0e-9f3b-2d6c7e8f9a10")

// fakeCgroupFS makes a cgroup v2 tree with the given directories under root.
func fakeCgroupFS(t *testing.T, root string, dirs ...string) {
	t.Helper()
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cgroup.controllers"), []byte("cpu memory\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

var podCgroupTestLayouts = map[string]struct {
	dirs []string
	want podCgroupLayout
}{
	"systemd": {
		dirs: []string{"system.slice/containerd.service", "kubepods.slice/kubepods-besteffort.slice",
			"kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod0b6c1f4e_6a1d_4c0e_9f3b_2d6c7e8f9a10.slice/cri-containerd-abc.scope"},
		want: podCgroupLayout{root: "/kubepods.slice", systemd: true},
	},
	"systemd guaranteed": {
		dirs: []string{"kubepods.slice/kubepods-pod0b6c1f4e_6a1d_4c0e_9f3b_2d6c7e8f9a10.slice"},
		want: podCgroupLayout{root: "/kubepods.slice", systemd: true},
	},
	"cgroupfs": {
		dirs: []string{"kubepods/besteffort/pod0b6c1f4e-6a1d-4c0e-9f3b-2d6c7e8f9a10/abc"},
		want: podCgroupLayout{root: "/kubepods"},
	},
	"custom root": {
		dirs: []string{"pods/kubepods/burstable/pod0b6c1f4e-6a1d-4c0e-9f3b-2d6c7e8f9a10"},
		want: podCgroupLayout{root: "/pods/kubepods"},
	},
	"kind": {
		dirs: []string{"init.scope", "kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/kubelet-kubepods-burstable-pod0b6c1f4e_6a1d_4c0e_9f3b_2d6c7e8f9a10.slice"},
		want: podCgroupLayout{root: "/kubelet.slice/kubelet-kubepods.slice", systemd: true},
	},
}

func TestFindPodCgroupLayout(t *testing.T) {
	for name, tc := range podCgroupTestLayouts {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			fakeCgroupFS(t, root, tc.dirs...)
			got, ok := findPodCgroupLayout(root, map[types.UID]bool{"other": true, podCgroupTestUID: true})
			if !ok || got != tc.want {
				t.Fatalf("findPodCgroupLayout = %+v, %v; want %+v", got, ok, tc.want)
			}
		})
	}
}

func TestFindPodCgroupLayoutRefuses(t *testing.T) {
	uids := map[types.UID]bool{podCgroupTestUID: true}
	for name, tc := range map[string]struct {
		dirs []string
		v1   bool
		uids map[types.UID]bool
	}{
		"no node pods":  {dirs: []string{"kubepods/pod" + string(podCgroupTestUID)}},
		"other pod":     {dirs: []string{"kubepods/podffffffff-6a1d-4c0e-9f3b-2d6c7e8f9a10"}, uids: uids},
		"cgroup v1":     {dirs: []string{"memory/kubepods/pod" + string(podCgroupTestUID)}, v1: true, uids: uids},
		"too deep":      {dirs: []string{"a/b/c/d/kubepods/pod" + string(podCgroupTestUID)}, uids: uids},
		"not a kubelet": {dirs: []string{"pod" + string(podCgroupTestUID)}, uids: uids},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			fakeCgroupFS(t, root, tc.dirs...)
			if tc.v1 {
				if err := os.Remove(filepath.Join(root, "cgroup.controllers")); err != nil {
					t.Fatal(err)
				}
			}
			if got, ok := findPodCgroupLayout(root, tc.uids); ok {
				t.Fatalf("findPodCgroupLayout = %+v, want none", got)
			}
		})
	}
}

// A fresh node runs only pods of excluded namespaces, so the container
// collection is empty; the gateway must still learn the kubelet's pods cgroup.
func TestTryStartGatewayLearnsPodCgroupFromHost(t *testing.T) {
	for name, tc := range podCgroupTestLayouts {
		t.Run(name, func(t *testing.T) {
			hostRoot := t.TempDir()
			fakeCgroupFS(t, filepath.Join(hostRoot, "sys/fs/cgroup"), tc.dirs...)
			saved := host.HostRoot
			host.HostRoot = hostRoot
			t.Cleanup(func() { host.HostRoot = saved })

			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kube-proxy-x", UID: podCgroupTestUID},
				Spec: corev1.PodSpec{NodeName: "node-a"}, Status: corev1.PodStatus{Phase: corev1.PodRunning}}
			s := &Service{options: ServiceOptions{
				Kubernetes: fake.NewSimpleClientset(proxyTestNode("node-a", "10.244.0.0/24", "10.0.1.10"), pod),
				NodeName:   "node-a", AgentNamespace: "kubescape", Containers: &containercollection.ContainerCollection{},
				// Stop right after the cgroup check: the netns upstream needs the seccomp directory.
				Gateway: GatewayOptions{Enabled: true, NetNSUpstream: true},
			}}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			err := s.tryStartGateway(ctx, t.TempDir())
			if err == nil || !strings.Contains(err.Error(), "seccomp directory") {
				t.Fatalf("tryStartGateway = %v, want it past the pods cgroup check", err)
			}
			layout, known, _, _, _ := s.podCgroupLayout()
			if !known || layout != tc.want {
				t.Fatalf("podCgroupLayout = %+v, %v; want %+v", layout, known, tc.want)
			}
		})
	}
}

// A failed pod listing must show in the retry error, apart from a node with no matching cgroup.
func TestTryStartGatewayReportsPodListError(t *testing.T) {
	client := fake.NewSimpleClientset(proxyTestNode("node-a", "10.244.0.0/24", "10.0.1.10"))
	client.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", errors.New("no RBAC"))
	})
	s := &Service{options: ServiceOptions{Kubernetes: client, NodeName: "node-a", AgentNamespace: "kubescape",
		Containers: &containercollection.ContainerCollection{}, Gateway: GatewayOptions{Enabled: true, NetNSUpstream: true}}}
	err := s.tryStartGateway(context.Background(), t.TempDir())
	if !apierrors.IsForbidden(err) || !strings.Contains(err.Error(), "list node pods") {
		t.Fatalf("tryStartGateway = %v, want the Forbidden pod listing", err)
	}
}
