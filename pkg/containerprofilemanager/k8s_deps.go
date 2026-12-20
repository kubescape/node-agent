package containerprofilemanager

import (
	"context"

	"github.com/kubescape/k8s-interface/workloadinterface"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The profile recorder reads Kubernetes through the narrow interfaces below
// instead of importing the K8s client, client-go or the Inspektor Gadget k8s
// inventory. The K8s agent passes the real implementations
// (k8sclient.K8sClientInterface, k8sclient.NewEndpointSliceLister and
// iginventory.New); an agent with no cluster passes nil for each.

// WorkloadGetter is the one K8s client method the recorder uses.
// k8sclient.K8sClientInterface satisfies it.
type WorkloadGetter interface {
	GetWorkload(namespace, kind, name string) (workloadinterface.IWorkload, error)
}

// EndpointSliceLister lists the EndpointSlices of a service, to resolve a
// named service target port. k8sclient.NewEndpointSliceLister returns the
// client-go one.
type EndpointSliceLister interface {
	ListEndpointSlices(ctx context.Context, namespace string, opts metav1.ListOptions) (*discoveryv1.EndpointSliceList, error)
}

// PeerObject is the pod or service that owns a peer IP in the k8s inventory.
type PeerObject struct {
	Name      string
	Namespace string
	Labels    map[string]string
	// HostNetwork is set for a pod that uses the host network. Always false
	// for a service.
	HostNetwork bool
}

// K8sInventory names a peer IP from the cluster's pod and service inventory.
// The recorder calls Start once when it is created and Stop in Close.
// iginventory.New adapts the Inspektor Gadget k8s inventory cache.
type K8sInventory interface {
	Start()
	Stop()
	PodByIP(ip string) (PeerObject, bool)
	ServiceByIP(ip string) (PeerObject, bool)
}
