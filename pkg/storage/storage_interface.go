package storage

import (
	"github.com/kubescape/node-agent/pkg/storage/profileclient"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	spdxv1beta1 "github.com/kubescape/storage/pkg/generated/clientset/versioned/typed/softwarecomposition/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
)

// ProfileClient is profileclient.ProfileClient.
type ProfileClient = profileclient.ProfileClient

// ReadyNotifier is profileclient.ReadyNotifier.
type ReadyNotifier = profileclient.ReadyNotifier

// ProfileCreator is profileclient.ProfileCreator.
type ProfileCreator = profileclient.ProfileCreator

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
