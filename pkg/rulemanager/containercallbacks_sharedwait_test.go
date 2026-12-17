package rulemanager

import (
	"testing"
	"time"

	"github.com/goradd/maps"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/node-agent/pkg/objectcache"
	objectcachev1 "github.com/kubescape/node-agent/pkg/objectcache/v1"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func podContainer(namespace, podName, containerID string) *containercollection.Container {
	c := &containercollection.Container{}
	c.Runtime.ContainerID = containerID
	c.K8s.Namespace = namespace
	c.K8s.PodName = podName
	c.K8s.ContainerName = "app"
	return c
}

func newSharedDataCache() *objectcachev1.RuleObjectCacheMock {
	return &objectcachev1.RuleObjectCacheMock{
		ContainerIDToSharedData: maps.NewSafeMap(map[string]*objectcache.WatchedContainerData{}),
	}
}

// A container removed before its shared data arrives must not keep
// startRuleManager in the shared-data backoff, which otherwise runs for its
// 15 minute default and then logs an error.
func TestStartRuleManager_StopsWaitingWhenContainerRemoved(t *testing.T) {
	rm := newTestRuleManager(t.Context())
	rm.objectCache = newSharedDataCache()

	container := podContainer("ns", "pod-a", "short-lived")
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		rm.startRuleManager(container, "ns/pod-a/app", done)
	}()

	time.Sleep(50 * time.Millisecond) // let it enter the wait
	close(done)

	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("startRuleManager kept waiting for shared data after the container was removed")
	}
	assert.False(t, rm.podToWorkload.Has(utils.CreateK8sPodID("ns", "pod-a")))
}

// The wait still returns the shared data when it arrives while the container
// is running, and the pod gets bound to its workload.
func TestStartRuleManager_BindsWorkloadOnceSharedDataArrives(t *testing.T) {
	cache := newSharedDataCache()
	rm := newTestRuleManager(t.Context())
	rm.podToWorkload.Copy(maps.StdMap[string, *podWorkloadBinding]{})
	rm.objectCache = cache

	container := podContainer("ns", "pod-a", "running")
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		rm.startRuleManager(container, "ns/pod-a/app", done)
	}()

	cache.SetSharedContainerData("running", &objectcache.WatchedContainerData{Wlid: "wlid://cluster-c/namespace-ns/deployment-app"})
	podID := utils.CreateK8sPodID("ns", "pod-a")
	require.True(t, waitForCondition(t, 5*time.Second, func() bool { return rm.podToWorkload.Has(podID) }),
		"the pod was not bound after its shared data arrived")
	binding, _ := rm.podToWorkload.Load(podID)
	assert.Equal(t, "wlid://cluster-c/namespace-ns/deployment-app", binding.wlid)

	close(done)
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("startRuleManager did not return after the container was removed")
	}
}
