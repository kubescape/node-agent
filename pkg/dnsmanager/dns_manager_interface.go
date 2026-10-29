package dnsmanager

import (
	mapset "github.com/deckarep/golang-set/v2"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection/containertypes"
	"github.com/kubescape/node-agent/pkg/utils"
)

type DNSManagerClient interface {
	ReportEvent(dnsEvent utils.DNSEvent)
	ReportExitEvent(exitEvent utils.ExitEvent)
	ContainerCallback(notif containercollection.PubSubEvent)
}

type DNSResolver interface {
	ResolveIPAddress(containerID string, ipAddr string) (string, bool)
	ResolveContainerProcessToCloudServices(containerID string, pid uint32) mapset.Set[string]
}
