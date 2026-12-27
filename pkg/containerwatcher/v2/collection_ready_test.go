package containerwatcher

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	eventtypes "github.com/inspektor-gadget/inspektor-gadget/pkg/types"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/containerprofilemanager"
	"github.com/kubescape/node-agent/pkg/containerwatcher"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/panjf2000/ants/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestStartFailureDoesNotCloseUninitializedContainerCollection(t *testing.T) {
	cw := &ContainerWatcher{
		cfg:                             config.Config{EnableFIM: true},
		containerProfileManager:         containerprofilemanager.CreateContainerProfileManagerMock(),
		containerCollection:             &containercollection.ContainerCollection{},
		containerEolNotificationChannel: make(chan *containercollection.Container, 1),
		prepareHost:                     func() error { return nil },
	}
	cw.startCollection = func(context.Context) error { return errors.New("collection initialization failed") }

	err := cw.Start(context.Background())
	require.Error(t, err)
	assert.ErrorContains(t, err, "collection initialization failed")
	waitClosed(t, cw.containerEolHandlerDone, "EOL handler after failed collection initialization")

	cw.startCollection = func(context.Context) error { return nil }
	cw.startTracing = func(context.Context, <-chan struct{}, time.Time) error { return nil }
	require.NoError(t, cw.Start(context.Background()))
	cw.Stop()
	waitClosed(t, cw.containerEolHandlerDone, "EOL handler after retry Start and Stop")
}

func TestStartFailureRollsBackFailedContainerCollectionInitialization(t *testing.T) {
	cw := &ContainerWatcher{
		containerProfileManager:         containerprofilemanager.CreateContainerProfileManagerMock(),
		containerCollection:             &containercollection.ContainerCollection{},
		containerEolNotificationChannel: make(chan *containercollection.Container, 1),
		prepareHost:                     func() error { return nil },
	}
	cw.startCollection = func(context.Context) error {
		cw.containerCollectionInitAttempted = true
		return cw.containerCollection.Initialize(
			containercollection.WithPubSub(func(containercollection.PubSubEvent) {}),
			func(*containercollection.ContainerCollection) error {
				return errors.New("later initialization option failed")
			},
		)
	}

	require.Error(t, cw.Start(context.Background()))
	assert.Panics(t, func() { _ = cw.containerCollection.Initialize() }, "rollback should leave the failed collection closed")
	retryErr := cw.Start(context.Background())
	require.Error(t, retryErr)
	assert.ErrorContains(t, retryErr, "current lifecycle state")
}

func TestSuppressFailedCollectionAddCallbacks(t *testing.T) {
	var notifications int
	collection := &containercollection.ContainerCollection{}
	require.NoError(t, collection.Initialize(containercollection.WithPubSub(func(containercollection.PubSubEvent) {
		notifications++
	})))

	suppressFailedCollectionAddCallbacks(collection)
	collection.AddContainer(&containercollection.Container{
		Runtime: containercollection.RuntimeMetadata{BasicRuntimeMetadata: eventtypes.BasicRuntimeMetadata{ContainerID: "staged-container"}},
	})
	assert.Zero(t, notifications, "rollback must not publish staged container adds")
	collection.Close()
}

func TestStartTracingFailureKeepsCollectionForFallbackEOLCleanup(t *testing.T) {
	ctx := context.Background()
	eolHandled := make(chan struct{})
	cw := &ContainerWatcher{
		cfg:                             config.Config{EnableFIM: true},
		containerProfileManager:         containerprofilemanager.CreateContainerProfileManagerMock(),
		containerCollection:             &containercollection.ContainerCollection{},
		containerEolNotificationChannel: make(chan *containercollection.Container, 1),
		unregisterContainerFn:           func(*containercollection.Container) { close(eolHandled) },
		prepareHost:                     func() error { return nil },
	}
	cw.startCollection = func(context.Context) error {
		if err := cw.containerCollection.Initialize(); err != nil {
			return err
		}
		cw.containerCollectionInitialized = true
		return nil
	}
	cw.startTracing = func(context.Context, <-chan struct{}, time.Time) error {
		return errors.New("tracing startup failed")
	}

	err := cw.Start(ctx)
	require.Error(t, err)
	assert.True(t, cw.fallbackCollectionActive)
	cw.containerEolNotificationChannel <- &containercollection.Container{}
	waitClosed(t, eolHandled, "EOL cleanup during FIM-only fallback")

	cw.Stop()
	assert.False(t, cw.fallbackCollectionActive)
	assert.False(t, cw.containerCollectionInitialized)
}

func TestStartTracingFailureFallbackKeepsContainerMetadataMonitoring(t *testing.T) {
	path := filepath.Join(t.TempDir(), "filter.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"includeNamespaces":[],"excludeNamespaces":["payments"]}`), 0600))
	cfg := config.Config{EnableFIM: true, NamespaceFilterFile: path}
	require.NoError(t, cfg.InitializeNamespaceFilter())

	pod := &corev1.Pod{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{Namespace: "test", Name: "same-name", UID: "pod-uid"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "test:1"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{Name: "app", ContainerID: "containerd://original-container"}}},
	}
	scheme := k8sruntime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))
	client := dynamicfake.NewSimpleDynamicClient(scheme, pod)
	missingAttempted := make(chan struct{}, 1)
	client.PrependReactor("get", "pods", func(action k8stesting.Action) (bool, k8sruntime.Object, error) {
		if action.(k8stesting.GetAction).GetName() == "missing-pod" {
			select {
			case missingAttempted <- struct{}{}:
			default:
			}
			return true, nil, errors.New("pod not found")
		}
		return false, nil, nil
	})
	k8sCache := &countingK8sObjectCache{}
	cw := &ContainerWatcher{
		cfg:                             cfg,
		containerProfileManager:         containerprofilemanager.CreateContainerProfileManagerMock(),
		containerCollection:             &containercollection.ContainerCollection{},
		containerEolNotificationChannel: make(chan *containercollection.Container, 1),
		objectCache:                     &countingObjectCache{k8sCache: k8sCache},
		k8sClient:                       &k8sinterface.KubernetesApi{Context: t.Context(), DynamicClient: client},
		metrics:                         metricsmanager.NewMetricsMock(),
		clusterName:                     "test",
	}
	cw.startCollection = func(context.Context) error {
		if err := cw.containerCollection.Initialize(); err != nil {
			return err
		}
		cw.containerCollectionInitialized = true
		return nil
	}
	cw.startTracing = func(context.Context, <-chan struct{}, time.Time) error {
		return errors.New("tracing startup failed")
	}

	require.Error(t, cw.Start(context.Background()))
	require.True(t, cw.fallbackCollectionActive)
	require.Error(t, cw.ctx.Err(), "tracing failure must cancel the tracing context")

	container := &containercollection.Container{}
	container.Runtime.ContainerID = "original-container"
	container.K8s.Namespace, container.K8s.PodName, container.K8s.ContainerName = "test", "same-name", "app"
	container.K8s.PodUID = "pod-uid"
	cw.containerCollection.AddContainer(container)
	cw.containerCallbackAsync(containercollection.PubSubEvent{Type: containercollection.EventTypeAddContainer, Container: container})

	data := k8sCache.GetSharedContainerData("original-container")
	require.NotNil(t, data, "fallback collection must still acquire metadata for newly discovered containers")
	require.Equal(t, "pod-uid", data.PodUID)

	// Cancellation through Stop must still end metadata retries.
	retryContainer := &containercollection.Container{}
	retryContainer.Runtime.ContainerID = "retry-container"
	retryContainer.K8s.Namespace, retryContainer.K8s.PodName, retryContainer.K8s.ContainerName = "test", "missing-pod", "app"
	cw.containerCollection.AddContainer(retryContainer)
	retryDone := make(chan struct{})
	go func() {
		defer close(retryDone)
		cw.setSharedWatchedContainerData(retryContainer)
	}()
	waitClosed(t, missingAttempted, "first metadata lookup for the backoff retry")
	select {
	case <-retryDone:
		t.Fatal("metadata retry returned before shutdown canceled the collection")
	default:
	}
	cw.Stop()
	waitClosed(t, retryDone, "metadata retry after Stop")
	require.Error(t, cw.collectionCtx.Err())
	assert.False(t, cw.fallbackCollectionActive)
}

func TestStopReleasesSaturatedWorkerPoolBeforeJoiningLoop(t *testing.T) {
	workerStarted := make(chan struct{})
	releaseWorker := make(chan struct{})
	var releaseOnce sync.Once
	pool, err := ants.NewPoolWithFunc(1, func(any) {
		close(workerStarted)
		<-releaseWorker
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(releaseWorker) })
		pool.Release()
	})
	require.NoError(t, pool.Invoke(&events.EnrichedEvent{}))
	waitClosed(t, workerStarted, "saturated pool worker")

	ctx, cancel := context.WithCancel(context.Background())
	cw := &ContainerWatcher{
		running:    true,
		ctx:        ctx,
		cancel:     cancel,
		workerPool: pool,
		workerChan: make(chan *events.EnrichedEvent, 1),
	}
	workerDone := make(chan struct{})
	cw.workerPoolDone = workerDone
	go func() {
		defer close(workerDone)
		cw.workerPoolLoop()
	}()
	cw.workerChan <- &events.EnrichedEvent{}

	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	for pool.Waiting() == 0 {
		select {
		case <-deadline.C:
			t.Fatal("worker loop never blocked submitting to the saturated pool")
		default:
			runtime.Gosched()
		}
	}

	stopped := make(chan struct{})
	go func() {
		cw.Stop()
		close(stopped)
	}()
	releaseDeadline := time.Now().Add(time.Second)
	for !pool.IsClosed() && time.Now().Before(releaseDeadline) {
		runtime.Gosched()
	}
	if !pool.IsClosed() {
		t.Fatal("Stop did not release the saturated pool before joining its worker loop")
	}
	releaseOnce.Do(func() { close(releaseWorker) })
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("Stop did not finish after the saturated pool was released")
	}
}

type startRecordingTracer struct {
	eventType utils.EventType
	started   chan struct{}
	stopped   chan struct{}
}

func (t *startRecordingTracer) Start(context.Context) error {
	close(t.started)
	return nil
}
func (t *startRecordingTracer) Stop() error {
	if t.stopped != nil {
		close(t.stopped)
	}
	return nil
}
func (t *startRecordingTracer) GetName() string               { return string(t.eventType) }
func (t *startRecordingTracer) GetEventType() utils.EventType { return t.eventType }
func (t *startRecordingTracer) IsEnabled(config.Config) bool  { return true }
func (t *startRecordingTracer) wasStarted() bool              { return isClosed(t.started) }
func newStartRecordingTracer(e utils.EventType) *startRecordingTracer {
	return &startRecordingTracer{eventType: e, started: make(chan struct{})}
}

func newStopRecordingTracer(e utils.EventType) *startRecordingTracer {
	tracer := newStartRecordingTracer(e)
	tracer.stopped = make(chan struct{})
	return tracer
}

type staticTracerFactory []containerwatcher.TracerInterface

func (f staticTracerFactory) CreateAllTracers(manager containerwatcher.TracerRegistrer) {
	for _, tracer := range f {
		manager.RegisterTracer(tracer)
	}
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// TestStartAllTracersWaitsForCollectionReadyHook: the procfs scan starts while
// the hook runs, but no eBPF tracer starts until the hook has returned.
func TestStartAllTracersWaitsForCollectionReadyHook(t *testing.T) {
	procfs := newStopRecordingTracer(utils.ProcfsEventType)
	exec := newStopRecordingTracer(utils.ExecveEventType)
	tm := NewTracerManager(config.Config{}, staticTracerFactory{procfs, exec})
	gate := make(chan struct{})
	tm.beforeEBPFTracers = gate

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- tm.StartAllTracers(ctx) }()

	waitClosed(t, procfs.started, "procfs tracer start")
	time.Sleep(100 * time.Millisecond)
	assert.False(t, exec.wasStarted(), "eBPF tracer started before the collection-ready hook returned")

	close(gate)
	waitClosed(t, exec.started, "eBPF tracer start")
	cancel() // skip the 2 s stagger after the last tracer
	assert.ErrorIs(t, <-result, context.Canceled)
	waitClosed(t, exec.stopped, "eBPF tracer cleanup after canceled startup")
	waitClosed(t, procfs.stopped, "procfs tracer cleanup after canceled startup")
}

// TestStartAllTracersCancelledWhileWaitingForHook: a cancelled start returns
// without starting an eBPF tracer.
func TestStartAllTracersCancelledWhileWaitingForHook(t *testing.T) {
	procfs := newStopRecordingTracer(utils.ProcfsEventType)
	exec := newStartRecordingTracer(utils.ExecveEventType)
	tm := NewTracerManager(config.Config{}, staticTracerFactory{procfs, exec})
	tm.beforeEBPFTracers = make(chan struct{}) // never closed

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- tm.StartAllTracers(ctx) }()
	waitClosed(t, procfs.started, "procfs tracer start")
	cancel()
	assert.ErrorIs(t, <-result, context.Canceled)
	assert.False(t, exec.wasStarted())
	waitClosed(t, procfs.stopped, "procfs tracer cleanup while waiting for collection-ready hook")
}

func TestStopAllTracersStopsProcfsTracer(t *testing.T) {
	procfs := newStopRecordingTracer(utils.ProcfsEventType)
	tm := NewTracerManager(config.Config{}, staticTracerFactory{procfs})
	require.NoError(t, tm.StartAllTracers(context.Background()))
	assert.NoError(t, tm.StopAllTracers())
	waitClosed(t, procfs.stopped, "procfs tracer during manager shutdown")
}

// TestStartAllTracersBoundsWaitForHook: a hook that never returns delays the
// eBPF tracers only up to the bound.
func TestStartAllTracersBoundsWaitForHook(t *testing.T) {
	procfs := newStartRecordingTracer(utils.ProcfsEventType)
	exec := newStartRecordingTracer(utils.ExecveEventType)
	tm := NewTracerManager(config.Config{}, staticTracerFactory{procfs, exec})
	tm.beforeEBPFTracers = make(chan struct{}) // a hung hook: never closed
	begin := time.Now()
	tm.beforeEBPFTracersDeadline = begin.Add(200 * time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- tm.StartAllTracers(ctx) }()

	waitClosed(t, procfs.started, "procfs tracer start")
	time.Sleep(50 * time.Millisecond)
	assert.False(t, exec.wasStarted(), "eBPF tracer started before the bound")
	waitClosed(t, exec.started, "eBPF tracer start after the bound")
	assert.GreaterOrEqual(t, time.Since(begin), 200*time.Millisecond)
	cancel() // skip the 2 s stagger after the last tracer
	assert.ErrorIs(t, <-result, context.Canceled)
}

func TestRunCollectionReady(t *testing.T) {
	t.Run("no hook", func(t *testing.T) {
		cw := &ContainerWatcher{}
		assert.True(t, isClosed(cw.runCollectionReady(context.Background())))
	})

	t.Run("context done before the collection is ready", func(t *testing.T) {
		called := false
		cw := &ContainerWatcher{}
		cw.OnCollectionReady(func() { called = true }, 0)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		done := cw.runCollectionReady(ctx)
		assert.True(t, isClosed(done))
		assert.False(t, called, "hook ran although the start was cancelled")
	})

	t.Run("done closes only after the hook returns", func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		cw := &ContainerWatcher{}
		registered := cw.OnCollectionReady(func() {
			close(entered)
			<-release
		}, 0)
		done := cw.runCollectionReady(context.Background())
		waitClosed(t, entered, "hook entry")
		assert.False(t, isClosed(done))
		assert.False(t, isClosed(registered))
		close(release)
		waitClosed(t, done, "hook return")
		waitClosed(t, registered, "OnCollectionReady channel after the hook returned")
	})

	t.Run("hook runs at most once", func(t *testing.T) {
		calls := 0
		cw := &ContainerWatcher{}
		cw.OnCollectionReady(func() { calls++ }, 0)
		waitClosed(t, cw.runCollectionReady(context.Background()), "first run")
		waitClosed(t, cw.runCollectionReady(context.Background()), "second run")
		assert.Equal(t, 1, calls)
	})
}

// TestAwaitCollectionReadyBounded: Start's wait for a hook still blocked ends
// at the bound (Start then returns and releases the lock Ready needs), while
// the hook's own channel stays open until it returns.
func TestAwaitCollectionReadyBounded(t *testing.T) {
	release := make(chan struct{})
	cw := &ContainerWatcher{}
	registered := cw.OnCollectionReady(func() { <-release }, 0)
	done := cw.runCollectionReady(context.Background())

	begin := time.Now()
	assert.False(t, awaitCollectionReady(done, begin.Add(100*time.Millisecond)), "a blocked hook reported done")
	elapsed := time.Since(begin)
	assert.GreaterOrEqual(t, elapsed, 100*time.Millisecond)
	assert.Less(t, elapsed, 2*time.Second)
	assert.False(t, isClosed(registered), "channel closed while the hook still runs")

	close(release)
	waitClosed(t, registered, "OnCollectionReady channel after the hook returned")
	assert.True(t, awaitCollectionReady(done, time.Time{}))
}

// TestStartFailureClosesHookChannel: a Start that returns before the
// collection is ready never runs the hook and closes its channel, so a caller
// waiting on it is not stuck; Ready is not held.
func TestStartFailureClosesHookChannel(t *testing.T) {
	called := false
	cw := &ContainerWatcher{running: true} // Start fails at once: already running
	registered := cw.OnCollectionReady(func() { called = true }, time.Minute)
	assert.Error(t, cw.Start(context.Background()))
	waitClosed(t, registered, "OnCollectionReady channel after a failed Start")
	assert.False(t, called)
	assert.True(t, cw.Ready())
}

// TestContainerEOLHandlerStopsWithWatcherLifecycle verifies that Stop joins
// the EOL handler even while its parent context remains active.
func TestContainerEOLHandlerStopsWithWatcherLifecycle(t *testing.T) {
	parentCtx, cancelParent := context.WithCancel(context.Background())
	defer cancelParent()
	handlerEntered, releaseHandler := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseHandler) }) }
	defer release()

	cw := &ContainerWatcher{
		containerProfileManager:         containerprofilemanager.CreateContainerProfileManagerMock(),
		containerEolNotificationChannel: make(chan *containercollection.Container, 1),
		unregisterContainerFn: func(*containercollection.Container) {
			close(handlerEntered)
			<-releaseHandler
		},
		prepareHost: func() error { return nil },
	}
	cw.startCollection = func(context.Context) error { return nil }
	cw.startTracing = func(context.Context, <-chan struct{}, time.Time) error { return nil }
	require.NoError(t, cw.Start(parentCtx))
	cw.containerEolNotificationChannel <- &containercollection.Container{}
	waitClosed(t, handlerEntered, "container EOL handler callback entry")

	stopped := make(chan struct{})
	go func() { cw.Stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("Stop returned before the in-flight EOL handler finished")
	case <-time.After(50 * time.Millisecond):
	}
	release()
	waitClosed(t, stopped, "ContainerWatcher.Stop after the EOL handler finished")
	assert.False(t, cw.Ready())
	assert.NoError(t, parentCtx.Err(), "the parent context was canceled with the watcher")
}

// TestStartBoundsWaitForHungHook drives the real Start with the collection
// and the tracing pipeline stubbed: a hook that never returns delays Start
// only up to maxTracerDelay, after which Start returns, releases its lock and
// Ready answers, while the hook's channel stays open.
func TestStartBoundsWaitForHungHook(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	cw := &ContainerWatcher{containerProfileManager: containerprofilemanager.CreateContainerProfileManagerMock()}
	cw.startCollection = func(context.Context) error { return nil }
	var pipelineDeadline time.Time
	cw.startTracing = func(_ context.Context, _ <-chan struct{}, deadline time.Time) error {
		pipelineDeadline = deadline
		return nil
	}
	registered := cw.OnCollectionReady(func() { <-release }, 200*time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	begin := time.Now()
	result := make(chan error, 1)
	go func() { result <- cw.Start(ctx) }()
	select {
	case err := <-result:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Start waited for the hung hook past its bound")
	}
	assert.GreaterOrEqual(t, time.Since(begin), 200*time.Millisecond, "Start did not wait for the hook up to the bound")
	assert.False(t, pipelineDeadline.IsZero(), "the tracing pipeline got no bound")

	ready := make(chan bool, 1)
	go func() { ready <- cw.Ready() }()
	select {
	case r := <-ready:
		assert.True(t, r)
	case <-time.After(time.Second):
		t.Fatal("Ready blocked after Start returned")
	}
	assert.False(t, isClosed(registered), "hook channel closed while the hook still runs")
}
