// Package k8sclient holds the K8s client interface the agent uses, its mock,
// and helpers that need client-go.
package k8sclient

import (
	"context"

	"github.com/kubescape/k8s-interface/k8sinterface"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

type K8sClientInterface interface {
	GetWorkload(namespace, kind, name string) (k8sinterface.IWorkload, error)
	CalculateWorkloadParentRecursive(workload k8sinterface.IWorkload) (string, string, error)
	GetKubernetesClient() kubernetes.Interface
	GetDynamicClient() dynamic.Interface
}

// EndpointSliceLister lists EndpointSlices through the client's client-go
// clientset. It satisfies containerprofilemanager.EndpointSliceLister.
type EndpointSliceLister struct {
	client K8sClientInterface
}

// NewEndpointSliceLister returns a lister over client, or nil for a nil client.
func NewEndpointSliceLister(client K8sClientInterface) *EndpointSliceLister {
	if client == nil {
		return nil
	}
	return &EndpointSliceLister{client: client}
}

// ListEndpointSlices lists the EndpointSlices in namespace. With no client or
// no clientset (a nil lister included) it returns an empty list and no error.
func (l *EndpointSliceLister) ListEndpointSlices(ctx context.Context, namespace string, opts metav1.ListOptions) (*discoveryv1.EndpointSliceList, error) {
	if l == nil || l.client == nil {
		return &discoveryv1.EndpointSliceList{}, nil
	}
	cs := l.client.GetKubernetesClient()
	if cs == nil {
		return &discoveryv1.EndpointSliceList{}, nil
	}
	return cs.DiscoveryV1().EndpointSlices(namespace).List(ctx, opts)
}
