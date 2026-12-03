package igbackend

import (
	"context"
	"maps"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
)

// productPinManifest is pin's manifest digest for the running architecture,
// "" when IG pins none for it.
func productPinManifest(pin fullruntime.SharedProductImagePin) string {
	for _, p := range pin.Platforms {
		if p.Arch == goruntime.GOARCH {
			return p.ManifestDigest
		}
	}
	return ""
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
	var want []string
	for _, pin := range fullruntime.SharedProductImagePins() {
		for _, p := range pin.Platforms {
			if !slices.Contains(want, p.Arch) {
				want = append(want, p.Arch)
			}
		}
	}
	slices.Sort(want)
	if len(want) == 0 {
		t.Fatal("IG pins no product architecture")
	}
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

// TestSelectSharedManifestRefusesEmptyPin: an architecture without a pin is
// refused before the index is read.
func TestSelectSharedManifestRefusesEmptyPin(t *testing.T) {
	_, err := selectSharedManifest(context.Background(), nil, "enforce-exec-shared:g19pkg128", "", goruntime.GOARCH)
	if err == nil || !strings.Contains(err.Error(), "no pinned manifest for "+goruntime.GOARCH) {
		t.Fatalf("err %v, want a refusal naming the missing pin", err)
	}
}
