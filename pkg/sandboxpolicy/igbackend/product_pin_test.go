package igbackend

import (
	"context"
	"maps"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"

	"oras.land/oras-go/v2"
)

// productLayoutManifest is the manifest digest of image for the running
// architecture in store (SharedImageManifest): the digest an agent image
// build would record for that archive.
func productLayoutManifest(t *testing.T, store oras.ReadOnlyTarget, image string) string {
	t.Helper()
	m, err := SharedImageManifest(context.Background(), store, image, goruntime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// otherProductArch is the product architecture this binary is not.
func otherProductArch() string {
	if goruntime.GOARCH == "arm64" {
		return "amd64"
	}
	return "arm64"
}

// TestSectionPinsCoverProductArches fails when a section loses (or gains) an
// architecture the exec product images cover: VerifySectionImages would
// otherwise check fewer images and pass, and the section would only be
// refused on the node.
func TestSectionPinsCoverProductArches(t *testing.T) {
	// The architectures of the exec product images (IG's product kernel
	// gate admits amd64 and arm64).
	want := []string{"amd64", "arm64"}
	for section, pins := range sectionManifests {
		if got := slices.Sorted(maps.Keys(pins)); !slices.Equal(got, want) {
			t.Errorf("section %s pins %v, the exec product images %v", section, got, want)
		}
		for arch, d := range pins {
			if !strings.HasPrefix(d, "sha256:") || len(d) != len("sha256:")+64 {
				t.Errorf("section %s %s pin %q is not a sha256 digest", section, arch, d)
			}
		}
	}
}

// TestSelectSharedManifestRefusesEmptyPin: an architecture without a
// recorded manifest digest (a build that recorded none) is refused before
// the index is read.
func TestSelectSharedManifestRefusesEmptyPin(t *testing.T) {
	_, err := selectSharedManifest(context.Background(), nil, "enforce-exec-shared:g19pkg128", "", goruntime.GOARCH)
	if err == nil || !strings.Contains(err.Error(), "no recorded manifest for "+goruntime.GOARCH) {
		t.Fatalf("err %v, want a refusal naming the missing digest", err)
	}
}
