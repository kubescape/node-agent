package containerwatcher

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"testing"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/containerwatcher"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/objectcache"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	nestedTestParentID = "1111111111111111111111111111111111111111111111111111111111111111"
	nestedTestID       = "2222222222222222222222222222222222222222222222222222222222222222"
)

func newNestedTestWatcher(t *testing.T) (*ContainerWatcher, *countingK8sObjectCache, *containercollection.Container) {
	t.Helper()
	k8sCache := &countingK8sObjectCache{}
	cw := &ContainerWatcher{
		cfg:                 config.Config{NodeName: "test-node"},
		objectCache:         &countingObjectCache{k8sCache: k8sCache},
		metrics:             metricsmanager.NewMetricsMock(),
		containerCollection: &containercollection.ContainerCollection{},
		// k8sClient stays nil: any API server lookup panics the test.
	}
	parent := &containercollection.Container{}
	parent.Runtime.ContainerID = nestedTestParentID
	parent.Runtime.ContainerPID = 4242
	parent.Runtime.RuntimeName = "containerd"
	parent.K8s.Namespace = "ns"
	parent.K8s.PodName = "pod"
	parent.K8s.PodUID = "pod-uid"
	parent.K8s.ContainerName = "daemon"
	parent.K8s.PodLabels = map[string]string{"app": "x"}
	cw.containerCollection.AddContainer(parent)

	k8sCache.K8sObjectCacheMock.SetSharedContainerData(nestedTestParentID, &objectcache.WatchedContainerData{
		ContainerID:    nestedTestParentID,
		PodName:        "pod",
		PodUID:         "pod-uid",
		Namespace:      "ns",
		Wlid:           "wlid://cluster-c/namespace-ns/deployment-d",
		WorkloadUID:    "wl-uid",
		WorkloadLabels: map[string]string{"team": "y"},
		ImageTag:       "daemon:latest",
		ImageID:        "sha256:daemon",
		ContainerType:  objectcache.Container,
		ContainerIndex: 1,
		LabelOverrides: map[string]string{"kind": "Deployment"},
	})
	t.Cleanup(func() {
		if c := cw.containerCollection.GetContainer(nestedTestID); c != nil {
			utils.UnmarkNestedContainer(c)
		}
	})
	return cw, k8sCache, parent
}

func nestedTestSpec() containerwatcher.NestedContainer {
	return containerwatcher.NestedContainer{
		ContainerID:       nestedTestID,
		ParentContainerID: nestedTestParentID,
		Name:              "job-step",
		ImageName:         "alpine:3",
		PID:               uint32(os.Getpid()),
	}
}

func TestRegisterNestedContainer_InheritsParent(t *testing.T) {
	cw, k8sCache, _ := newNestedTestWatcher(t)

	require.NoError(t, cw.RegisterNestedContainer(nestedTestSpec()))

	c := cw.containerCollection.GetContainer(nestedTestID)
	require.NotNil(t, c)
	assert.True(t, utils.IsNestedContainer(c))
	parentID, _ := utils.NestedContainerParent(c)
	assert.Equal(t, nestedTestParentID, parentID)
	assert.Equal(t, uint32(os.Getpid()), c.Runtime.ContainerPID)
	assert.Equal(t, "job-step", c.Runtime.ContainerName)
	assert.Equal(t, "alpine:3", c.Runtime.ContainerImageName)
	assert.Equal(t, "ns", c.K8s.Namespace)
	assert.Equal(t, "pod", c.K8s.PodName)
	assert.Equal(t, "pod-uid", c.K8s.PodUID)
	assert.Equal(t, "job-step", c.K8s.ContainerName)
	assert.Equal(t, map[string]string{"app": "x"}, c.K8s.PodLabels)

	data := k8sCache.GetSharedContainerData(nestedTestID)
	require.NotNil(t, data)
	assert.Equal(t, nestedTestID, data.ContainerID)
	assert.Equal(t, "wlid://cluster-c/namespace-ns/deployment-d", data.Wlid)
	assert.Equal(t, "wl-uid", data.WorkloadUID)
	assert.Equal(t, "pod-uid", data.PodUID)
	assert.Equal(t, map[string]string{"team": "y"}, data.WorkloadLabels)
	assert.Equal(t, map[string]string{"kind": "Deployment"}, data.LabelOverrides)
	// The parent's image is not the nested container's.
	assert.Empty(t, data.ImageTag)
	assert.Empty(t, data.ImageID)
}

func TestRegisterNestedContainer_ShortIDName(t *testing.T) {
	cw, _, _ := newNestedTestWatcher(t)
	spec := nestedTestSpec()
	spec.Name = ""
	require.NoError(t, cw.RegisterNestedContainer(spec))
	c := cw.containerCollection.GetContainer(nestedTestID)
	require.NotNil(t, c)
	// The tracers skip a pod container without a container name.
	assert.Equal(t, nestedTestID[:12], c.K8s.ContainerName)
}

func TestRegisterNestedContainer_Rejects(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*containerwatcher.NestedContainer)
	}{
		{"unknown parent", func(s *containerwatcher.NestedContainer) { s.ParentContainerID = "3333" }},
		{"no pid", func(s *containerwatcher.NestedContainer) { s.PID = 0 }},
		{"pid 1", func(s *containerwatcher.NestedContainer) { s.PID = 1 }},
		{"invalid id", func(s *containerwatcher.NestedContainer) { s.ContainerID = "a/b" }},
		{"same as parent", func(s *containerwatcher.NestedContainer) { s.ContainerID = nestedTestParentID }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cw, k8sCache, _ := newNestedTestWatcher(t)
			spec := nestedTestSpec()
			tt.modify(&spec)
			assert.Error(t, cw.RegisterNestedContainer(spec))
			assert.Nil(t, k8sCache.GetSharedContainerData(nestedTestID))
		})
	}
}

func TestRegisterNestedContainer_ParentWithoutSharedData(t *testing.T) {
	cw, k8sCache, _ := newNestedTestWatcher(t)
	k8sCache.K8sObjectCacheMock.DeleteSharedContainerData(nestedTestParentID)
	assert.ErrorIs(t, cw.RegisterNestedContainer(nestedTestSpec()), containerwatcher.ErrNestedParentNotReady)
	assert.Nil(t, cw.containerCollection.GetContainer(nestedTestID))
}

func TestRegisterNestedContainer_NestedParentRejected(t *testing.T) {
	cw, _, _ := newNestedTestWatcher(t)
	require.NoError(t, cw.RegisterNestedContainer(nestedTestSpec()))
	spec := nestedTestSpec()
	spec.ContainerID = "4444444444444444444444444444444444444444444444444444444444444444"
	spec.ParentContainerID = nestedTestID
	assert.Error(t, cw.RegisterNestedContainer(spec))
}

func TestRegisterNestedContainer_Idempotent(t *testing.T) {
	cw, _, _ := newNestedTestWatcher(t)
	require.NoError(t, cw.RegisterNestedContainer(nestedTestSpec()))
	first := cw.containerCollection.GetContainer(nestedTestID)
	require.NoError(t, cw.RegisterNestedContainer(nestedTestSpec()))
	assert.Same(t, first, cw.containerCollection.GetContainer(nestedTestID))

	other := nestedTestSpec()
	other.ParentContainerID = "5555"
	assert.Error(t, cw.RegisterNestedContainer(other))
}

func TestContainerCallbackAsync_NestedContainer_NoAPILookup(t *testing.T) {
	cw, k8sCache, _ := newNestedTestWatcher(t)
	require.NoError(t, cw.RegisterNestedContainer(nestedTestSpec()))
	c := cw.containerCollection.GetContainer(nestedTestID)

	require.NotPanics(t, func() {
		cw.containerCallbackAsync(containercollection.PubSubEvent{Type: containercollection.EventTypeAddContainer, Container: c})
	})
	assert.NotNil(t, k8sCache.GetSharedContainerData(nestedTestID))

	cw.containerCallbackAsync(containercollection.PubSubEvent{Type: containercollection.EventTypeRemoveContainer, Container: c})
	assert.Nil(t, k8sCache.GetSharedContainerData(nestedTestID))
	// Other receivers may still handle the remove event.
	assert.True(t, utils.IsNestedContainer(c))
}

// docker restart keeps the ID: a new instance is refused while the previous one
// is in the collection, and the previous instance's remove callback leaves the
// new instance's shared data alone.
func TestRegisterNestedContainer_Restart(t *testing.T) {
	cw, k8sCache, _ := newNestedTestWatcher(t)
	id := uniqueNestedTestID(t)
	first := nestedTestSpec()
	first.ContainerID = id
	require.NoError(t, cw.RegisterNestedContainer(first))
	old := cw.containerCollection.GetContainer(id)

	// The new instance's init is another live process.
	sleeper := exec.Command("sleep", "60")
	require.NoError(t, sleeper.Start())
	t.Cleanup(func() { _ = sleeper.Process.Kill(); _ = sleeper.Wait() })
	restarted := first
	restarted.PID = uint32(sleeper.Process.Pid)
	assert.ErrorIs(t, cw.RegisterNestedContainer(restarted), containerwatcher.ErrNestedPreviousInstance)

	// The termination watch removes the old instance; its callbacks run later.
	cw.containerCollection.RemoveContainer(id)
	require.NoError(t, cw.RegisterNestedContainer(restarted))
	current := cw.containerCollection.GetContainer(id)
	require.NotSame(t, old, current)
	assert.Equal(t, restarted.PID, current.Runtime.ContainerPID)

	cw.containerCallbackAsync(containercollection.PubSubEvent{Type: containercollection.EventTypeRemoveContainer, Container: old})
	assert.NotNil(t, k8sCache.GetSharedContainerData(id), "the new instance keeps its shared data")
	assert.True(t, utils.IsNestedContainer(current))
	t.Cleanup(func() { utils.UnmarkNestedContainer(current) })
}

// A remove callback of a previous instance may delete the shared data before
// the same registration comes again: the registration restores it.
func TestRegisterNestedContainer_IdempotentRestoresSharedData(t *testing.T) {
	cw, k8sCache, _ := newNestedTestWatcher(t)
	require.NoError(t, cw.RegisterNestedContainer(nestedTestSpec()))
	k8sCache.DeleteSharedContainerData(nestedTestID)
	require.NoError(t, cw.RegisterNestedContainer(nestedTestSpec()))
	assert.NotNil(t, k8sCache.GetSharedContainerData(nestedTestID))
}

// An instance removed while its process ran (a namespace filter change) may
// still be held by the collection's termination watch: a new instance of the
// ID is refused as a previous instance until that process is gone.
func TestRegisterNestedContainer_PreviousInstanceRemovedWhileRunning(t *testing.T) {
	cw, _, _ := newNestedTestWatcher(t)
	id := uniqueNestedTestID(t)
	first := nestedTestSpec()
	first.ContainerID = id
	require.NoError(t, cw.RegisterNestedContainer(first))
	old := cw.containerCollection.GetContainer(id)
	cw.containerCollection.RemoveContainer(id)
	cw.containerCallbackAsync(containercollection.PubSubEvent{Type: containercollection.EventTypeRemoveContainer, Container: old})

	sleeper := exec.Command("sleep", "60")
	require.NoError(t, sleeper.Start())
	t.Cleanup(func() { _ = sleeper.Process.Kill(); _ = sleeper.Wait() })
	restarted := first
	restarted.PID = uint32(sleeper.Process.Pid)
	assert.ErrorIs(t, cw.RegisterNestedContainer(restarted), containerwatcher.ErrNestedPreviousInstance)
	assert.Nil(t, cw.containerCollection.GetContainer(id))
}

// uniqueNestedTestID returns a container ID used once per test run: the nested
// marker registry is global and keeps removed instances for a grace period.
func uniqueNestedTestID(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return hex.EncodeToString(b)
}
