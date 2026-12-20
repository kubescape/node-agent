// Package iginventory adapts the Inspektor Gadget k8s inventory cache to the
// profile recorder's containerprofilemanager.K8sInventory, so the recorder
// does not import the inventory (and client-go) itself.
package iginventory

import (
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/common"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/containerprofilemanager"
)

type inventory struct {
	cache common.K8sInventoryCache
}

// New wraps cache. It returns nil for a nil cache, so the recorder sees no
// inventory, as it did when the cache could not be created.
func New(cache common.K8sInventoryCache) containerprofilemanager.K8sInventory {
	if cache == nil {
		return nil
	}
	return &inventory{cache: cache}
}

// Default returns the process-wide Inspektor Gadget k8s inventory cache
// (common.GetK8sInventoryCache), wrapped. When the cache cannot be created it
// logs at debug level and returns nil, as the profile manager did when it
// created the cache itself.
func Default() containerprofilemanager.K8sInventory {
	cache, err := common.GetK8sInventoryCache()
	if err != nil {
		logger.L().Debug("failed to initialize k8s inventory cache in container profile manager", helpers.Error(err))
		return nil
	}
	return New(cache)
}

func (i *inventory) Start() { i.cache.Start() }

func (i *inventory) Stop() { i.cache.Stop() }

func (i *inventory) PodByIP(ip string) (containerprofilemanager.PeerObject, bool) {
	pod := i.cache.GetPodByIp(ip)
	if pod == nil {
		return containerprofilemanager.PeerObject{}, false
	}
	return containerprofilemanager.PeerObject{
		Name:        pod.Name,
		Namespace:   pod.Namespace,
		Labels:      pod.Labels,
		HostNetwork: pod.Spec.HostNetwork,
	}, true
}

func (i *inventory) ServiceByIP(ip string) (containerprofilemanager.PeerObject, bool) {
	svc := i.cache.GetSvcByIp(ip)
	if svc == nil {
		return containerprofilemanager.PeerObject{}, false
	}
	return containerprofilemanager.PeerObject{
		Name:      svc.Name,
		Namespace: svc.Namespace,
		Labels:    svc.Labels,
	}, true
}
