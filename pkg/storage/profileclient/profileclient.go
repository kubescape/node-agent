// Package profileclient holds the storage client interfaces of the profile
// path (fetch, create, ready), without the generated storage clientset that
// package storage's StorageClient and its mock import. Package storage
// re-exports each name.
package profileclient

import (
	"context"

	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ProfileClient reads container profiles from storage.
type ProfileClient interface {
	GetContainerProfile(ctx context.Context, namespace, name string) (*v1beta1.ContainerProfile, error)
	// ListContainerProfiles lists ContainerProfiles in a namespace, optionally
	// filtered by a label selector — used to gather the fragments of a signed
	// bundle (label signature.kubescape.io/bundle=<name>).
	ListContainerProfiles(ctx context.Context, namespace string, opts metav1.ListOptions) (*v1beta1.ContainerProfileList, error)
}

// ReadyNotifier is a storage client that tells when storage was first ready
// (Storage: WaitReady succeeded). A nil channel means ready.
type ReadyNotifier interface {
	Ready() <-chan struct{}
}

// ProfileCreator defines the interface for creating container profiles
type ProfileCreator interface {
	CreateContainerProfileDirect(profile *v1beta1.ContainerProfile) error
}
