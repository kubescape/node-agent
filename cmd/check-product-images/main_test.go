package main

import (
	"archive/tar"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	orasoci "oras.land/oras-go/v2/content/oci"
)

// writeProductArchive writes an OCI layout tar holding the exec product
// image, one manifest per product architecture, whose eBPF object layer is
// object.
func writeProductArchive(t *testing.T, object string) string {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	store, err := orasoci.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	var manifests []ocispec.Descriptor
	for _, arch := range []string{"amd64", "arm64"} {
		layer, err := oras.PushBytes(ctx, store, "application/vnd.gadget.ebpf.program.v1+binary", []byte(object+"-"+arch))
		if err != nil {
			t.Fatal(err)
		}
		m, err := oras.PackManifest(ctx, store, oras.PackManifestVersion1_1, "application/vnd.gadget.config.v1+yaml", oras.PackManifestOptions{
			Layers: []ocispec.Descriptor{layer},
			// Fixed, so archives written in different seconds are the same.
			ManifestAnnotations: map[string]string{ocispec.AnnotationCreated: "2020-01-01T00:00:00Z"},
		})
		if err != nil {
			t.Fatal(err)
		}
		m.Platform = &ocispec.Platform{OS: "linux", Architecture: arch}
		manifests = append(manifests, m)
	}
	data, err := json.Marshal(ocispec.Index{Versioned: specs.Versioned{SchemaVersion: 2}, MediaType: ocispec.MediaTypeImageIndex, Manifests: manifests})
	if err != nil {
		t.Fatal(err)
	}
	index, err := oras.PushBytes(ctx, store, ocispec.MediaTypeImageIndex, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Tag(ctx, index, "ghcr.io/inspektor-gadget/gadget/enforce-exec-shared:g19pkg128"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "archive.tar")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := tar.NewWriter(f)
	if err := w.AddFS(os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestSameProduct: make gadgets checks the exported tracers.tar against the
// product images archive it built. Both archives carry the same tag. The same
// product image passes; a tracers.tar whose product image under that tag has
// other manifests (another build's, from the shared ig store) fails.
func TestSameProduct(t *testing.T) {
	ctx := context.Background()
	built := writeProductArchive(t, "elf")
	if err := runArchives(ctx, "-same-product", writeProductArchive(t, "elf"), built); err != nil {
		t.Fatalf("the same product image: %v", err)
	}
	err := runArchives(ctx, "-same-product", writeProductArchive(t, "other-elf"), built)
	if err == nil || !strings.Contains(err.Error(), "differ from the built ones") {
		t.Fatalf("another product image: %v", err)
	}
	if err := runArchives(ctx, "-same-product", built, filepath.Join(t.TempDir(), "missing.tar")); err == nil {
		t.Fatal("a missing built archive passed")
	}
}

// TestCheckProductImagesComparesFirst: make check-product-images prints the
// linker flags only after the -same-product comparison against the archive
// built for the pinned commit has passed.
func TestCheckProductImagesComparesFirst(t *testing.T) {
	out, err := exec.Command("make", "-n", "-s", "-C", "../..", "check-product-images", "PRODUCT_IMAGES_DIR=/built", "IG_PRODUCT_COMMIT=abc").CombinedOutput()
	if err != nil {
		t.Fatalf("make -n check-product-images: %v\n%s", err, out)
	}
	recipe := string(out)
	same := strings.Index(recipe, "-same-product /built/abc.tar tracers.tar >&2 &&")
	flags := strings.Index(recipe, "-ldflags tracers.tar")
	if same < 0 || flags < same {
		t.Fatalf("check-product-images does not compare with the built archive before it prints the flags:\n%s", recipe)
	}
}
