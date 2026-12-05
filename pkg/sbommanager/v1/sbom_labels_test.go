package v1

import (
	"strings"
	"testing"

	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/stretchr/testify/assert"
	"k8s.io/apimachinery/pkg/util/validation"
)

func TestLabelsFromImageID(t *testing.T) {
	digest := "sha256:94cbbb94f8d6bdf2529d5f9c5279ac4c7411182f4e8e5a3d0b5e8f10a465f73a"
	tests := []struct {
		name    string
		imageID string
		want    map[string]string
	}{
		{
			name:    "digest reference",
			imageID: "quay.io/kubescape/kubevuln@" + digest,
			want: map[string]string{
				helpersv1.ImageIDMetadataKey:   "quay-io-kubescape-kubevuln-sha256-94cbbb94f8d6bdf2529d5f9c5279a",
				helpersv1.ImageNameMetadataKey: "quay-io-kubescape-kubevuln",
			},
		},
		{
			name:    "tag with uppercase",
			imageID: "docker.io/library/nginx:v1.0-RC1",
			want: map[string]string{
				helpersv1.ImageIDMetadataKey:   "docker-io-library-nginx-v1-0-rc1",
				helpersv1.ImageNameMetadataKey: "docker-io-library-nginx",
				helpersv1.ImageTagMetadataKey:  "v1-0-rc1",
			},
		},
		{
			name:    "tag ending in two replaced characters",
			imageID: "quay.io/team/app:v1_.",
			want: map[string]string{
				helpersv1.ImageIDMetadataKey:   "quay-io-team-app-v1",
				helpersv1.ImageNameMetadataKey: "quay-io-team-app",
				helpersv1.ImageTagMetadataKey:  "v1",
			},
		},
		{
			name:    "uppercase registry host",
			imageID: "Registry.Example.com/team/app@" + digest,
			want: map[string]string{
				helpersv1.ImageIDMetadataKey:   "registry-example-com-team-app-sha256-94cbbb94f8d6bdf2529d5f9c52",
				helpersv1.ImageNameMetadataKey: "registry-example-com-team-app",
			},
		},
		{
			// the 63-character cut lands on the "__" in the repository name
			name:    "truncation lands on a run of dashes",
			imageID: "registry.example.com/org/very-long-repository-name-for-testin__x@" + digest,
			want: map[string]string{
				helpersv1.ImageIDMetadataKey:   "registry-example-com-org-very-long-repository-name-for-testin",
				helpersv1.ImageNameMetadataKey: "registry-example-com-org-very-long-repository-name-for-testin",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := labelsFromImageID(tt.imageID)
			assert.Equal(t, tt.want, got)
			for key, value := range got {
				assert.Empty(t, validation.IsDNS1123Label(value), "label %s=%q", key, value)
			}
		})
	}
}

// Host SBOM names and labels go through sanitize too. A host ID is the node
// name or the machine-id, and for both the result must not change, or the
// node's existing host SBOM would be left behind under its old name.
func TestSanitizeKeepsHostIDs(t *testing.T) {
	for hostID, want := range map[string]string{
		"node-1":                                 "node-1",
		"ip-10-0-1-5.eu-west-1.compute.internal": "ip-10-0-1-5-eu-west-1-compute-internal",
		"aks-nodepool1-12345678-vmss000000":      "aks-nodepool1-12345678-vmss000000",
		"0123456789abcdef0123456789abcdef":       "0123456789abcdef0123456789abcdef",
		strings.Repeat("a", 70):                  strings.Repeat("a", 63),
	} {
		assert.Equal(t, want, sanitize(strings.ToLower(hostID)), hostID)
	}
}
