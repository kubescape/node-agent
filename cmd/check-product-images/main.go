// Command check-product-images checks the exec and section product images
// in a built tracers.tar.
//
// By default it checks the archive against the product manifest digests
// recorded in this binary (integration.VerifyCompiledInImages): build it with
// the same -ldflags as the agent binary, as build/Dockerfile does, and it
// fails unless the archive is the one the agent binary records. Each image
// must resolve in the archive to its recorded (exec) or pinned (section)
// manifest digest for every architecture (amd64 and arm64: one tracers.tar
// serves both agent images), and every blob each manifest references must be
// present and digest-verified. A build that recorded no digests fails.
//
// With -ldflags it reads the archive instead: it checks the section images,
// reads the exec product image's manifest of each architecture with the
// same checks, and prints the linker flags that record them in the agent
// binary (integration.ProductManifestFlags). make docker-build passes them
// to the image build.
//
// With -sections it checks the section images only, for an archive built
// without the product images (make gadgets SKIP_PRODUCT_IMAGES=1).
//
// With -same-product BUILT_TAR it reads the exec product image of both
// archives as -ldflags does and fails unless their manifests are the same:
// make gadgets runs it after the export, with the product images archive it
// built for the pinned IG commit, so a tracers.tar that took another build's
// product image from the shared ig store fails.
//
// Usage: check-product-images [-ldflags|-sections|-same-product BUILT_TAR] [TRACERS_TAR]   (default tracers.tar)
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/integration"
	"oras.land/oras-go/v2"
	orasoci "oras.land/oras-go/v2/content/oci"
)

func main() {
	archive := "tracers.tar"
	args := os.Args[1:]
	mode, built := "", ""
	if len(args) > 0 && (args[0] == "-sections" || args[0] == "-ldflags") {
		mode, args = args[0], args[1:]
	} else if len(args) > 1 && args[0] == "-same-product" {
		mode, built, args = args[0], args[1], args[2:]
	}
	switch len(args) {
	case 0:
	case 1:
		archive = args[0]
	default:
		fmt.Fprintln(os.Stderr, "usage: check-product-images [-ldflags|-sections|-same-product BUILT_TAR] [TRACERS_TAR]")
		os.Exit(2)
	}
	ctx := context.Background()
	if _, err := os.Stat(archive); errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "check-product-images: %s does not exist; run `make gadgets` first\n", archive)
		os.Exit(1)
	}
	err := runArchives(ctx, mode, archive, built)
	if err != nil {
		fmt.Fprintf(os.Stderr, "check-product-images: %s: %v\n", archive, err)
		os.Exit(1)
	}
}

// runArchives opens archive (and, with -same-product, built) and runs mode.
func runArchives(ctx context.Context, mode, archive, built string) error {
	store, err := orasoci.NewFromTar(ctx, archive)
	if err != nil {
		return err
	}
	if mode == "-same-product" {
		other, err := orasoci.NewFromTar(ctx, built)
		if err != nil {
			return fmt.Errorf("%s: %w", built, err)
		}
		if err := integration.SameProductManifests(ctx, other, store); err != nil {
			return fmt.Errorf("against %s: %w", built, err)
		}
		fmt.Printf("check-product-images: %s: the exec product image is the one of %s\n", archive, built)
		return nil
	}
	return run(ctx, mode, archive, store)
}

func run(ctx context.Context, mode, archive string, store oras.ReadOnlyTarget) error {
	switch mode {
	case "-ldflags":
		if err := igbackend.VerifySectionImages(ctx, store); err != nil {
			return err
		}
		flags, err := integration.ProductManifestFlags(ctx, store)
		if err != nil {
			return err
		}
		fmt.Println(flags)
	case "-sections":
		if err := igbackend.VerifySectionImages(ctx, store); err != nil {
			return err
		}
		fmt.Printf("check-product-images: %s: the section images match their pinned manifest digests and their blobs verify\n", archive)
	default:
		if err := integration.VerifyCompiledInImages(ctx, store); err != nil {
			return err
		}
		fmt.Printf("check-product-images: %s: all enforcement images match the manifest digests this binary records and their blobs verify\n", archive)
	}
	return nil
}
