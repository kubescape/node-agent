package containerwatcher

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	mapset "github.com/deckarep/golang-set/v2"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	runtimeconfig "github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/types"
	igtypes "github.com/inspektor-gadget/inspektor-gadget/pkg/types"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/rulebindingmanager"
	"github.com/kubescape/workerpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/util/workqueue"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"
)

type rebindRuntime struct {
	runtimeapi.UnimplementedRuntimeServiceServer
	flakyLookups atomic.Int32
}

// The first lookup of the container "flaky" fails.
func (s *rebindRuntime) ContainerStatus(_ context.Context, r *runtimeapi.ContainerStatusRequest) (*runtimeapi.ContainerStatusResponse, error) {
	if r.ContainerId == "flaky" && s.flakyLookups.Add(1) == 1 {
		return nil, status.Error(codes.Unavailable, "temporary test error")
	}
	return &runtimeapi.ContainerStatusResponse{
		Status: &runtimeapi.ContainerStatus{
			Id: r.ContainerId, State: runtimeapi.ContainerState_CONTAINER_RUNNING,
			Metadata: &runtimeapi.ContainerMetadata{Name: "app"}, Image: &runtimeapi.ImageSpec{Image: "image"}, ImageRef: "image@sha256:abc",
		},
		Info: map[string]string{"info": fmt.Sprintf(`{"pid":%d}`, os.Getpid())},
	}, nil
}

func (*rebindRuntime) ListContainers(_ context.Context, r *runtimeapi.ListContainersRequest) (*runtimeapi.ListContainersResponse, error) {
	if id := r.GetFilter().GetId(); id != "" {
		return &runtimeapi.ListContainersResponse{Containers: []*runtimeapi.Container{{Id: id, PodSandboxId: "sandbox"}}}, nil
	}
	return &runtimeapi.ListContainersResponse{Containers: []*runtimeapi.Container{
		{Id: "current", PodSandboxId: "sandbox", State: runtimeapi.ContainerState_CONTAINER_RUNNING},
		{Id: "exited", PodSandboxId: "sandbox", State: runtimeapi.ContainerState_CONTAINER_EXITED},
	}}, nil
}

func (*rebindRuntime) ListPodSandbox(context.Context, *runtimeapi.ListPodSandboxRequest) (*runtimeapi.ListPodSandboxResponse, error) {
	return &runtimeapi.ListPodSandboxResponse{Items: []*runtimeapi.PodSandbox{{Id: "sandbox"}}}, nil
}

func newRebindWatcher(t *testing.T) (*ContainerWatcher, corev1.Pod) {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "runtime.sock")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	server := grpc.NewServer()
	runtimeapi.RegisterRuntimeServiceServer(server, &rebindRuntime{})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	pod := corev1.Pod{
		TypeMeta:   metav1.TypeMeta{Kind: "Pod", APIVersion: "v1"},
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "web", UID: "pod"},
		Spec:       corev1.PodSpec{NodeName: "node", Containers: []corev1.Container{{Name: "app", Image: "image:1"}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{
			Name: "app", ContainerID: "containerd://current", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
		}}},
	}
	events := make(chan rulebindingmanager.RuleBindingNotify)
	ctx, cancel := context.WithCancel(t.Context())
	scheme := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))
	cw := ContainerWatcher{
		clusterName: "test", metrics: metricsmanager.NewMetricsMock(), pool: workerpool.New(1),
		ctx: ctx, cfg: config.Config{EnableRuntimeDetection: true, NodeName: "node"},
		ruleManagedPods: mapset.NewSet[string](), ruleBindingPodNotify: &events,
		containerCollection: &containercollection.ContainerCollection{},
		k8sClient:           &k8sinterface.KubernetesApi{Context: ctx, KubernetesClient: fake.NewClientset(&pod), DynamicClient: dynamicfake.NewSimpleDynamicClient(scheme, &pod)},
		objectCache:         &countingObjectCache{k8sCache: &countingK8sObjectCache{}},
		runtime:             &runtimeconfig.RuntimeConfig{Name: igtypes.RuntimeNameContainerd, SocketPath: socket, RuntimeProtocol: runtimeconfig.RuntimeProtocolCRI},
	}
	t.Cleanup(cw.pool.StopWait)
	shared := cw.objectCache.K8sObjectCache()
	require.NoError(t, cw.containerCollection.Initialize(containercollection.WithPubSub(cw.containerCallback)))
	t.Cleanup(cw.containerCollection.Close)
	t.Cleanup(cancel)
	// Initialize the mock map before polling it from a different goroutine.
	shared.SetSharedContainerData("current", nil)
	shared.DeleteSharedContainerData("current")
	return &cw, pod
}

// restoreNow returns after one attempt.
func restoreNow(t *testing.T, cw *ContainerWatcher, key boundPod) {
	t.Helper()
	queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[boundPod]())
	queue.Add(key)
	queue.ShutDown()
	cw.restoreBoundPods(t.Context(), queue)
}

func TestUnbindBeforeFirstProfileEOL(t *testing.T) {
	cw, pod := newRebindWatcher(t)
	add := rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Added, pod)
	remove := rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Removed, pod)

	// A previous instance of this container finished profiling. The new
	// instance is already running, but its runtime add has not arrived yet.
	previous := makeTestContainer("previous", "default", "web", "app", 1)
	cw.containerCollection.AddContainer(previous)
	cw.addRunningContainers(&add)
	cw.unregisterContainer(previous)
	cw.addRunningContainers(&remove)
	require.Nil(t, cw.containerCollection.GetContainer("previous"))

	cw.callbacks = []containercollection.FuncNotify{cw.containerCallbackAsync}
	cw.addRunningContainers(&add)
	restoreNow(t, cw, boundPod{pod.Namespace, pod.Name, pod.UID})
	current := cw.containerCollection.GetContainer("current")
	require.NotNil(t, current)
	shared := cw.objectCache.K8sObjectCache()
	require.Eventually(t, func() bool { return shared.GetSharedContainerData("current") != nil }, time.Second, time.Millisecond)
	cw.addRunningContainers(&remove)
	require.Same(t, current, cw.containerCollection.GetContainer("current"), "unbinding must not end active profiling")
	require.NotNil(t, shared.GetSharedContainerData("current"))

	cw.unregisterContainer(current)
	require.Nil(t, cw.containerCollection.GetContainer("current"))
	require.Nil(t, shared.GetSharedContainerData("current"))
}

func TestRebindAfterDeferredCleanup(t *testing.T) {
	cw, pod := newRebindWatcher(t)
	events := *cw.ruleBindingPodNotify
	shared := cw.objectCache.K8sObjectCache()
	done := make(chan struct{})
	go func() { defer close(done); cw.startRunningContainers() }()
	defer func() { close(events); <-done }()
	original := makeTestContainer("current", "default", "web", "app", 1)
	cw.containerCollection.AddContainer(original)
	// Start with an already monitored instance.
	data, err := cw.getSharedWatchedContainerData(original)
	require.NoError(t, err)
	shared.SetSharedContainerData("current", data)
	cw.callbacks = []containercollection.FuncNotify{cw.containerCallbackAsync}
	add := rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Added, pod)
	remove := rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Removed, pod)
	cw.addRunningContainers(&add)
	cw.unregisterContainer(original)
	require.Same(t, original, cw.containerCollection.GetContainer("current"))
	cw.addRunningContainers(&remove)
	require.Nil(t, cw.containerCollection.GetContainer("current"))
	require.Nil(t, shared.GetSharedContainerData("current"))

	events <- add
	require.Eventually(t, func() bool { return cw.containerCollection.GetContainer("current") != nil }, 2*time.Second, time.Millisecond, "rebind did not restore the running container")
	restored := cw.containerCollection.GetContainer("current")
	require.NotSame(t, original, restored)
	require.Eventually(t, func() bool {
		data := shared.GetSharedContainerData("current")
		return data != nil && data.LateAdmission && data.PodUID == "pod"
	}, time.Second, time.Millisecond, "rebind must restore the current pod's shared data")
	cw.unregisterContainer(original)
	require.Same(t, restored, cw.containerCollection.GetContainer("current"))
	events <- remove
	require.Eventually(t, func() bool {
		return cw.containerCollection.GetContainer("current") == nil && shared.GetSharedContainerData("current") == nil
	}, time.Second, time.Millisecond, "the next unbind must clean up the restored instance")
}

func TestReconcileAfterHistoryEviction(t *testing.T) {
	cw, pod := newRebindWatcher(t)
	cw.admissionMu.Lock()
	cw.rememberEOL(makeTestContainer("current", "default", "web", "app", 1))
	cw.removedAfterEOL.Resize(1)
	cw.rememberEOL(makeTestContainer("other", "default", "other", "app", 2))
	cw.admissionMu.Unlock()
	require.False(t, cw.removedAfterEOL.Contains("current"))
	cw.ruleManagedPods.Add("default/deleted")
	events := *cw.ruleBindingPodNotify
	done := make(chan struct{})
	go func() { defer close(done); cw.startRunningContainers() }()
	defer func() { close(events); <-done }()
	// No finished IDs remain for web. Only the cache knows the current UID.
	pod.Status = corev1.PodStatus{}
	events <- rulebindingmanager.RuleBindingNotify{Reconcile: func(known []string) ([]rulebindingmanager.RuleBindingNotify, bool) {
		if len(known) != 1 || known[0] != "default/deleted" {
			t.Errorf("unexpected managed pods %v", known)
		}
		return []rulebindingmanager.RuleBindingNotify{
			rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Added, pod),
			rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Removed, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "deleted"}}),
		}, true
	}}
	require.Eventually(t, func() bool {
		return cw.containerCollection.GetContainer("current") != nil && !cw.ruleManagedPods.Contains("default/deleted")
	}, 3*time.Second, time.Millisecond)
}

func TestEmptyBindingReconciliation(t *testing.T) {
	cw, _ := newRebindWatcher(t)
	container := makeTestContainer("current", "default", "web", "app", 1)
	cw.containerCollection.AddContainer(container)
	ready := false
	guarded := false
	repair := rulebindingmanager.RuleBindingNotify{
		Reconcile:  func([]string) ([]rulebindingmanager.RuleBindingNotify, bool) { return nil, ready },
		HasBinding: func(string) bool { return false },
		RemoveIfUnbound: func(_ string, remove func()) bool {
			guarded = true
			remove()
			return true
		},
	}
	require.False(t, cw.reconcileBindings(&repair, nil))
	require.False(t, cw.ruleBindingsInitialized)
	ready = true
	require.True(t, cw.reconcileBindings(&repair, nil))
	cw.unregisterContainer(container)
	require.Nil(t, cw.containerCollection.GetContainer("current"), "an empty snapshot must allow unbound containers to finish profiling")
	require.NotNil(t, cw.hasBinding)
	require.True(t, guarded, "EOL must still check for a concurrent rebind")
}
