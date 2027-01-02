package cache

import (
	"time"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/goradd/maps"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/node-agent/internal/ttlcache"
	"github.com/kubescape/node-agent/pkg/rulemanager/rulecreator"
	rulemanagertypesv1 "github.com/kubescape/node-agent/pkg/rulemanager/types/v1"
)

func NewCacheMock(nodeName string) *RBCache {
	c := &RBCache{
		nodeName:          nodeName,
		allPods:           mapset.NewSet[string](),
		k8sClient:         k8sinterface.NewKubernetesApiMock(),
		ruleCreator:       &rulecreator.RuleCreatorMock{},
		podToRBNames:      maps.SafeMap[string, mapset.Set[string]]{},
		rbNameToPods:      maps.SafeMap[string, mapset.Set[string]]{},
		rulesForPod:       ttlcache.New[string, []rulemanagertypesv1.Rule](1000, 60*time.Second),
		notificationQueue: make(chan pendingNotification, 10000),
	}
	go c.processNotifications()
	return c
}
