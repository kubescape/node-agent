package storage

import (
	"context"

	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	spdxv1beta1 "github.com/kubescape/storage/pkg/generated/clientset/versioned/typed/softwarecomposition/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
)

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

type SbomClient interface {
	CreateSBOM(SBOM *v1beta1.SBOMSyft) (*v1beta1.SBOMSyft, error)
	GetSBOMMeta(name string) (*v1beta1.SBOMSyft, error)
	ReplaceSBOM(SBOM *v1beta1.SBOMSyft) (*v1beta1.SBOMSyft, error)
	// PatchSBOMAnnotations updates only metadata.annotations via a merge patch, never sending
	// spec. A nil value for a key deletes that annotation. Safe to call regardless of whether
	// the caller holds the SBOM's real spec (e.g. after a metadata-only GetSBOMMeta fetch),
	// since spec is never part of the patch payload.
	PatchSBOMAnnotations(name string, annotations map[string]any) (*v1beta1.SBOMSyft, error)
}

type StorageClient interface {
	GetStorageClient() spdxv1beta1.SpdxV1beta1Interface
}

// SeccompProfileClient defines the interface for SeccompProfile operations
// This interface abstracts the backend (storage vs CRD) from consumers
type SeccompProfileClient interface {
	WatchSeccompProfiles(namespace string, opts metav1.ListOptions) (watch.Interface, error)
	ListSeccompProfiles(namespace string, opts metav1.ListOptions) (*v1beta1.SeccompProfileList, error)
	GetSeccompProfile(namespace, name string) (*v1beta1.SeccompProfile, error)
}
