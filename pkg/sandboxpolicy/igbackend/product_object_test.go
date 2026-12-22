package igbackend

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// TestSharedProductObjectFromManifest: the product start passes IG the
// sha256 of the eBPF object layer of the manifest it verified
// (SharedNodeConfig.ProductObjectSHA256), so IG admits exactly that object;
// a manifest with no or two object layers, or a non-sha256 layer digest, is
// refused, and so is the archive read of the image build.
func TestSharedProductObjectFromManifest(t *testing.T) {
	ctx := context.Background()
	const ref = "ghcr.io/inspektor-gadget/gadget/shared:abi3-development"
	host := &ocispec.Platform{OS: "linux", Architecture: goruntime.GOARCH}
	store, manifest := testImageStore(t, ref, host)
	withSharedProductKernel(t, func() (fullruntime.KernelIdentity, error) { return testProductKernel, nil })
	profile := writeTestProfile(t, testSharedProductProfile)
	config, err := selectSharedProduct(ctx, SharedProductConfig{Image: SharedProductImage{Image: ref, ProfileFile: profile, ManifestDigest: manifest}, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	// testImageStoreManifests: the first manifest's layer is "elf-0".
	sum := sha256.Sum256([]byte("elf-0"))
	want := hex.EncodeToString(sum[:])
	if config.ProductObjectSHA256 != want || config.nodeConfig().ProductObjectSHA256 != want {
		t.Fatalf("object %q, node config %q, want %s", config.ProductObjectSHA256, config.nodeConfig().ProductObjectSHA256, want)
	}
	if got, err := SharedImageManifest(ctx, store, "shared:abi3-development", goruntime.GOARCH); err != nil || got != manifest {
		t.Fatalf("archive read %q %v, want %s", got, err, manifest)
	}
	if _, err := SharedImageManifest(ctx, store, "shared:abi3-development", "s390x"); err == nil || !strings.Contains(err.Error(), "0 manifests") {
		t.Fatalf("archive read without the architecture: %v", err)
	}

	layer := func(mediaType, data string) ocispec.Descriptor {
		return ocispec.Descriptor{MediaType: mediaType, Digest: digest.FromString(data), Size: int64(len(data))}
	}
	program := "application/vnd.gadget.ebpf.program.v1+binary"
	for name, layers := range map[string][]ocispec.Descriptor{
		"no object layer":   {layer("application/vnd.gadget.wasm.program.v1+binary", "wasm")},
		"two object layers": {layer(program, "a"), layer(program, "b")},
		"sha512 layer":      {{MediaType: program, Digest: digest.SHA512.FromString("a"), Size: 1}},
	} {
		if got, err := sharedProductObject(ocispec.Manifest{Layers: layers}); err == nil {
			t.Errorf("%s: object %q accepted", name, got)
		}
	}
	if got, err := sharedProductObject(ocispec.Manifest{Layers: []ocispec.Descriptor{layer("application/vnd.gadget.config.v1+yaml", "c"), layer(program, "elf")}}); err != nil || got != digest.FromString("elf").Encoded() {
		t.Fatalf("object %q %v", got, err)
	}
}

// TestSharedImageManifestReadsClassChange: the build-time read refuses a
// config whose class-change annotation the start check refuses, so the image
// build cannot record such an archive.
func TestSharedImageManifestReadsClassChange(t *testing.T) {
	const ref = "ghcr.io/inspektor-gadget/gadget/shared:abi3-development"
	for _, tc := range []struct {
		name, config string
		refused      bool
	}{
		{"advertised", "annotations:\n  " + fullruntime.SharedClassChangeAnnotation + ": \"1\"\n", false},
		{"not advertised", "annotations:\n  other: x\n", false},
		{"malformed", "annotations:\n  " + fullruntime.SharedClassChangeAnnotation + ": \"2\"\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, manifest := testImageStoreConfig(t, ref, []byte(tc.config))
			got, err := SharedImageManifest(context.Background(), store, ref, goruntime.GOARCH)
			if tc.refused {
				if err == nil || !strings.Contains(err.Error(), fullruntime.SharedClassChangeAnnotation) {
					t.Fatalf("malformed annotation: %q %v", got, err)
				}
				return
			}
			if err != nil || got != manifest {
				t.Fatalf("%q %v, want %s", got, err, manifest)
			}
		})
	}
}
